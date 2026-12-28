/* ===========================================================================
 * QuantaVirt Hypervisor - VMX Guest Execution Tests
 * File: boot/common/vmx_guest_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Test guests for verifying Intel VMX (VT-x) implementation.
 *
 * Mirrors the SVM guest tests in guest_test.c:
 *   Test 1: HLT guest
 *   Test 2: CPUID guest
 *   Test 3: VMCALL (hypercall) guest
 *   Test 4: I/O port guest
 *   Test 5: Loop guest (5 CPUID calls)
 *   Test 6: PCI discovery guest
 *   Test 7: MMIO decode guest (real mode)
 *   Test 8: Interrupt injection
 *   Test 9: VirtIO init
 *   Test 10: MMIO decode guest (64-bit long mode, guest page tables)
 *
 * Guest code runs in real mode with unrestricted guest + EPT, except
 * test 10, which runs in long mode with its own page tables.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/vmx.h>
#include <boot/vmx_nested.h>
#include <boot/multiboot2.h>
#include <boot/cpu.h>
#include <boot/print.h>
#include <boot/memory.h>
#include <boot/page_alloc.h>
#include <boot/tss.h>
#include <boot/gdt.h>
#include <boot/idt.h>
#include <boot/heap.h>
#include <boot/mm.h>
#include <boot/device_init.h>
#include <boot/insn_decode.h>
#include <boot/linux_boot.h>
#include <boot/string.h>
#include <boot/guest_mem_window.h>
#include <boot/guest_pt_walk.h>
#include <boot/guest_cpu_policy.h>
#include <boot/guest_fpu.h>
#include <side_channel/side_channel.h>
#include <boot/retbleed.h>

/* PIO dispatch (devices/common/pio.c) */
extern uint32_t pio_read(void *pio, uint16_t port, int size);
extern void pio_write(void *pio, uint16_t port, uint32_t val, int size);

/* MMIO dispatch (devices/common/mmio.c) */
extern uint64_t mmio_read(void *mmio, uint64_t addr, int size);
extern void mmio_write(void *mmio, uint64_t addr, uint64_t val, int size);

/* ===========================================================================
 * Provide missing extern functions required by vmcs.c
 * ===========================================================================
 */

void *heap_alloc(size_t size)
{
    return kmalloc(size);
}

void heap_free(void *ptr)
{
    kfree(ptr);
}

void serial_print(const char *s)
{
    kprintf("%s", s);
}

void serial_print_hex(uint64_t val)
{
    kprintf("0x%lx", val);
}

void *get_tss(void)
{
    return (void *)tss_get();
}

uint64_t get_gdt_base(void)
{
    gdt_pointer_t gdtp;
    __asm__ volatile("sgdt (%0)" : : "r"(&gdtp) : "memory");
    return gdtp.base;
}

uint64_t get_idt_base(void)
{
    struct { uint16_t limit; uint64_t base; } __attribute__((packed)) idtp;
    __asm__ volatile("sidt (%0)" : : "r"(&idtp) : "memory");
    return idtp.base;
}

/* ===========================================================================
 * Convenience macros for VMCS access
 * ===========================================================================
 */

#ifndef vmread
#define vmread(field) ({ uint64_t __v; vmx_vmread((field), &__v); __v; })
#endif
#ifndef vmwrite
#define vmwrite(field, val) vmx_vmwrite((field), (val))
#endif

/* ===========================================================================
 * EPT Identity Map
 * ===========================================================================
 * Intel VMX requires EPT when unrestricted guest is enabled.
 * We create a simple identity map covering the first 8MB so test
 * guests can access code/data at physical 0x7C00.
 */

static uint64_t g_eptp = 0;

static int setup_ept_identity_map(void)
{
    if (g_eptp != 0)
        return 0;  /* Already set up */

    const vmx_caps_t *caps = vmx_get_caps();

    /* Allocate EPT page tables (page-aligned, zeroed) */
    uint64_t *pml4 = (uint64_t *)page_alloc_zero();
    uint64_t *pdpt = (uint64_t *)page_alloc_zero();
    uint64_t *pd   = (uint64_t *)page_alloc_zero();

    if (!pml4 || !pdpt || !pd) {
        kprintf("[EPT] Failed to allocate EPT pages\n");
        return -1;
    }

    uint64_t pml4_pa = virt_to_phys(pml4);
    uint64_t pdpt_pa = virt_to_phys(pdpt);
    uint64_t pd_pa   = virt_to_phys(pd);

    /* PML4[0] -> PDPT (Read/Write/Execute) */
    pml4[0] = pdpt_pa | 0x7;

    /* PDPT[0] -> PD (Read/Write/Execute) */
    pdpt[0] = pd_pa | 0x7;

    /* PD entries: identity-map first 8MB using 2MB pages */
    for (int i = 0; i < 4; i++) {
        /* 2MB page: PA | PS(bit7) | MemType WB(bits 5:3=6) | RWX(bits 2:0=7) */
        pd[i] = ((uint64_t)i << 21) | (1ULL << 7) | (6ULL << 3) | 0x7;
    }

    /* Build EPTP: WB memory type | 4-level walk | PML4 PA */
    g_eptp = pml4_pa | VMX_EPTP_PAGE_WALK_4 | VMX_EPTP_MEM_TYPE_WB;
    if (caps->ept_ad_bits) {
        g_eptp |= VMX_EPTP_AD_ENABLE;
    }

    kprintf("[EPT] Identity map: 0-8MB, EPTP=0x%lx\n", (unsigned long)g_eptp);
    return 0;
}

/* ===========================================================================
 * Guest Code (same as SVM tests — x86 opcodes are identical)
 * ===========================================================================
 */

/* Test 1: CLI + HLT */
static const uint8_t guest_code_hlt[] = {
    0xFA,           /* CLI */
    0xF4,           /* HLT */
};

/* Test 2: CPUID leaf 0, CPUID leaf 1, CLI, HLT */
static const uint8_t guest_code_cpuid[] = {
    0x66, 0xB8, 0x00, 0x00, 0x00, 0x00,  /* MOV EAX, 0 */
    0x0F, 0xA2,                          /* CPUID */
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,  /* MOV EAX, 1 */
    0x0F, 0xA2,                          /* CPUID */
    0xFA,                                /* CLI */
    0xF4,                                /* HLT */
};

/* Test 3: VMCALL hypercall (VMX equivalent of VMMCALL) */
static const uint8_t guest_code_vmcall[] = {
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,  /* MOV EAX, 1 (HYPERCALL_EXIT) */
    0x0F, 0x01, 0xC1,                    /* VMCALL */
    0xFA,                                /* CLI */
    0xF4,                                /* HLT */
};

/* Test 4: I/O port writes to debug port 0xE9 */
static const uint8_t guest_code_io[] = {
    0xB0, 0x51,                          /* MOV AL, 'Q' */
    0xE6, 0xE9,                          /* OUT 0xE9, AL */
    0xB0, 0x56,                          /* MOV AL, 'V' */
    0xE6, 0xE9,                          /* OUT 0xE9, AL */
    0xFA,                                /* CLI */
    0xF4,                                /* HLT */
};

/* Test 5: Loop with 5 CPUID calls */
/* Exit-latency benchmark guest: 1000 x CPUID, then HLT. */
static const uint8_t guest_code_exit_bench[] = {
    0xBE, 0xE8, 0x03,                    /* MOV SI, 1000 */
    /* loop: (offset 3) */
    0x66, 0x31, 0xC0,                    /* XOR EAX, EAX */
    0x0F, 0xA2,                          /* CPUID */
    0x4E,                                /* DEC SI */
    0x75, 0xF8,                          /* JNZ loop */
    0xF4,                                /* HLT */
};
#define EXIT_BENCH_ITERATIONS 1000

/* Set while the benchmark guest runs, to keep per-exit logging out of it. */
static bool g_vmx_quiet = false;

/* First thing at each VM-exit landing, before any RET after the guest ran:
 * fill the RSB and, where boot chose it, untrain the Retbleed return thunk
 * (boot/common/retbleed.asm). Interrupts are off after a VM exit; the call
 * preserves every GPR (the guest's, at this point) and touches only RFLAGS. */
extern void qv_vmexit_return_hygiene(void);
#define QV_VMEXIT_RETURN_HYGIENE "call qv_vmexit_return_hygiene\n\t"

static const uint8_t guest_code_loop[] = {
    0x66, 0xB9, 0x05, 0x00, 0x00, 0x00,  /* MOV ECX, 5 */
    /* loop_start: (offset 0x06) */
    0x66, 0x51,                          /* PUSH ECX */
    0x66, 0xB8, 0x00, 0x00, 0x00, 0x40,  /* MOV EAX, 0x40000000 */
    0x0F, 0xA2,                          /* CPUID */
    0x66, 0x59,                          /* POP ECX */
    0x66, 0x49,                          /* DEC ECX */
    0x75, 0xF0,                          /* JNZ loop_start */
    0xFA,                                /* CLI */
    0xF4,                                /* HLT */
};

/* ===========================================================================
 * Test Infrastructure
 * ===========================================================================
 */

#define GUEST_CODE_ADDR     0x7C00
#define GUEST_STACK_ADDR    0x7C00

/* Exit statistics for VMX tests */
typedef struct {
    uint64_t total_exits;
    uint64_t hlt_exits;
    uint64_t cpuid_exits;
    uint64_t vmcall_exits;
    uint64_t io_exits;
    uint64_t cr_exits;
} vmx_test_stats_t;

static vmx_test_stats_t g_vmx_stats;

/* Exit result codes */
#define VMX_TEST_CONTINUE       0
#define VMX_TEST_HALT           1
#define VMX_TEST_HYPERCALL_EXIT 2
#define VMX_TEST_ERROR          (-1)

/* Static variable for GPR save/restore across VM exits.
 * After VM exit, all GPRs contain guest values. We can't rely on
 * register-allocated operands — instead, read this from memory
 * via RIP-relative addressing (which works because HOST_RIP
 * points to our code). */
static uint64_t *g_current_gprs;

static const char *vmx_exit_name(uint32_t reason)
{
    switch (reason) {
    case VMX_EXIT_HLT:      return "HLT";
    case VMX_EXIT_CPUID:    return "CPUID";
    case VMX_EXIT_VMCALL:   return "VMCALL";
    case VMX_EXIT_IO_INSTR: return "IO_INSTR";
    case VMX_EXIT_CR_ACCESS: return "CR_ACCESS";
    case 0:                 return "EXCEPTION_NMI";
    case 1:                 return "EXTERNAL_INTR";
    case 2:                 return "TRIPLE_FAULT";
    case 33:                return "INVALID_GUEST_STATE";
    case 48:                return "EPT_VIOLATION";
    case 49:                return "EPT_MISCONFIG";
    default:                return "OTHER";
    }
}

/**
 * Get pointer to a VMX guest register by x86 encoding index.
 * 0=RAX, 1=RCX, 2=RDX, 3=RBX, 4=RSP, 5=RBP, 6=RSI, 7=RDI, 8-15=R8-R15
 */
static uint64_t *vmx_get_reg(vmx_vcpu_t *vcpu, int reg_idx)
{
    switch (reg_idx) {
    case 0:  return &vcpu->rax;
    case 1:  return &vcpu->rcx;
    case 2:  return &vcpu->rdx;
    case 3:  return &vcpu->rbx;
    case 4:  return &vcpu->_rsp_placeholder;
    case 5:  return &vcpu->rbp;
    case 6:  return &vcpu->rsi;
    case 7:  return &vcpu->rdi;
    case 8:  return &vcpu->r8;
    case 9:  return &vcpu->r9;
    case 10: return &vcpu->r10;
    case 11: return &vcpu->r11;
    case 12: return &vcpu->r12;
    case 13: return &vcpu->r13;
    case 14: return &vcpu->r14;
    case 15: return &vcpu->r15;
    default: return NULL;
    }
}

/**
 * Handle EPT violation as MMIO access.
 * Decodes instruction at guest RIP, dispatches to MMIO framework.
 */
/* Guest memory base HPA — set during Linux guest setup */
static uint64_t g_linux_guest_mem_base = 0;

/* ===========================================================================
 * VMCS MSR Load/Store Areas for SYSCALL/SYSRET support
 *
 * VMX doesn't automatically save/restore STAR, LSTAR, CSTAR, SFMASK,
 * or KERNEL_GS_BASE between host and guest.  We must use the VMCS
 * MSR load/store mechanism so the CPU loads guest values on VM entry
 * and restores host values on VM exit.
 * ===========================================================================
 */
typedef struct {
    uint32_t index;
    uint32_t reserved;
    uint64_t value;
} __attribute__((packed)) vmx_msr_entry_t;

#define VMX_MSR_AREA_COUNT 6     /* entries in each area */
#define VMX_MSR_AREA_TSC_AUX 5    /* used only if the CPU has TSC_AUX */

/* Entries actually switched: 5, or 6 with TSC_AUX (RDTSCP/RDPID read it in
 * the guest, so the guest's value must be loaded; an MSR the CPU lacks in a
 * load list fails VM entry). Set in vmx_run_linux_guest(). */
static uint32_t g_vmx_msr_area_used = 5;

/* VM-entry: loaded into CPU before guest runs (guest MSR values) */
static vmx_msr_entry_t g_vmentry_msr_load[VMX_MSR_AREA_COUNT]
    __attribute__((aligned(16))) = {
    { 0xC0000081, 0, 0 }, /* STAR */
    { 0xC0000082, 0, 0 }, /* LSTAR */
    { 0xC0000083, 0, 0 }, /* CSTAR */
    { 0xC0000084, 0, 0 }, /* SFMASK */
    { 0xC0000102, 0, 0 }, /* KERNEL_GS_BASE */
    { 0xC0000103, 0, 0 }, /* TSC_AUX */
};

/* VM-exit store: CPU saves guest MSR values here on VM exit */
static vmx_msr_entry_t g_vmexit_msr_store[VMX_MSR_AREA_COUNT]
    __attribute__((aligned(16))) = {
    { 0xC0000081, 0, 0 },
    { 0xC0000082, 0, 0 },
    { 0xC0000083, 0, 0 },
    { 0xC0000084, 0, 0 },
    { 0xC0000102, 0, 0 },
    { 0xC0000103, 0, 0 },
};

/* VM-exit load: loaded into CPU after guest exits (host MSR values) */
static vmx_msr_entry_t g_vmexit_msr_load[VMX_MSR_AREA_COUNT]
    __attribute__((aligned(16))) = {
    { 0xC0000081, 0, 0 },
    { 0xC0000082, 0, 0 },
    { 0xC0000083, 0, 0 },
    { 0xC0000084, 0, 0 },
    { 0xC0000102, 0, 0 },
    { 0xC0000103, 0, 0 },
};

static int vmx_handle_mmio_insn(vmx_vcpu_t *vcpu, uint64_t gpa, guest_ram_t ram);

static int vmx_handle_ept_mmio(vmx_vcpu_t *vcpu, uint64_t gpa)
{
    guest_ram_t ram = { guest_ram_window_read, NULL };
    return vmx_handle_mmio_insn(vcpu, gpa, ram);
}

/* Nested VMX: L2 accessed L0's MMIO behind L1's EPT12 mapping. The
 * instruction is fetched from L2 memory (through EPT12), the access goes
 * to the L1 address EPT12 gives. */
static int vmx_handle_l2_mmio(vmx_vcpu_t *vcpu)
{
    guest_ram_t ram = { nvmx_l2_ram_read, vcpu };
    if (!g_vmx_quiet)
        kprintf("  [NVMX] L2 MMIO at L2 GPA 0x%llx -> L1 GPA 0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_PHYS_ADDR),
                (unsigned long long)nvmx_l2_mmio_gpa(vcpu));
    return vmx_handle_mmio_insn(vcpu, nvmx_l2_mmio_gpa(vcpu), ram);
}

static int vmx_handle_mmio_insn(vmx_vcpu_t *vcpu, uint64_t gpa, guest_ram_t ram)
{
    uint64_t rip = vmread(VMCS_GUEST_RIP);

    /* Determine CPU mode from CS access rights */
    uint64_t cs_ar = vmread(VMCS_GUEST_CS_ACCESS_RIGHTS);
    int mode = INSN_MODE_16;
    if (cs_ar & (1 << 13))        /* L bit — 64-bit */
        mode = INSN_MODE_64;
    else if (cs_ar & (1 << 14))   /* D/B bit — 32-bit */
        mode = INSN_MODE_32;

    /* Fetch the faulting instruction through the guest's own paging into a
     * local buffer. Every guest-controlled address is bounded by the guest
     * RAM window (this used to walk guest page tables, and outside 64-bit
     * mode use RIP itself, as raw host pointers). On VM exit the IA-32e
     * mode guest entry control holds the guest's EFER.LMA. */
    bool lma = (vmread(VMCS_ENTRY_CTLS) & VMX_ENTRY_IA32E_MODE) != 0;
    int paging = guest_paging_mode(vmread(VMCS_GUEST_CR0),
                                   vmread(VMCS_GUEST_CR4), lma);
    uint64_t la = rip;
    if (mode != INSN_MODE_64)
        la = (vmread(VMCS_GUEST_CS_BASE) + rip) & 0xFFFFFFFFULL;
    uint8_t insn[15];
    int insn_bytes = guest_fetch(&ram, paging, vmread(VMCS_GUEST_CR3), la,
                                 insn, (int)sizeof(insn));
    if (insn_bytes == 0) {
        kprintf("  [MMIO] Cannot fetch instruction at RIP=0x%llx\n",
                (unsigned long long)rip);
        return VMX_TEST_ERROR;
    }

    insn_mmio_decode_t decode;
    if (insn_decode_mmio(insn, insn_bytes, mode, &decode) != 0 || !decode.valid) {
        kprintf("  [MMIO] Failed to decode instruction at RIP=0x%llx\n",
                (unsigned long long)rip);
        return VMX_TEST_ERROR;
    }

    /* Only log MMIO for test guests (real mode), not Linux */
    if (g_linux_guest_mem_base == 0 && !g_vmx_quiet) {
        kprintf("  [MMIO] %s size=%d reg=%d at GPA=0x%llx (insn_len=%d)\n",
                decode.is_write ? "WRITE" : "READ",
                decode.access_size, decode.reg_index,
                (unsigned long long)gpa, decode.insn_len);
    }

    if (decode.is_write) {
        uint64_t *reg = decode.has_imm ? NULL : vmx_get_reg(vcpu, decode.reg_index);
        uint64_t val = insn_mmio_store_value(&decode, reg);
        mmio_write(NULL, gpa, val, decode.access_size);
    } else {
        uint64_t val = mmio_read(NULL, gpa, decode.access_size);
        insn_mmio_load_apply(&decode, val, vmx_get_reg(vcpu, decode.reg_index));
    }

    /* Advance RIP past the decoded instruction */
    vmwrite(VMCS_GUEST_RIP, rip + decode.insn_len);

    return VMX_TEST_CONTINUE;
}

/**
 * Advance guest RIP past current instruction (read from VMCS)
 */
static void vmx_skip_instruction(void)
{
    uint64_t rip = vmread(VMCS_GUEST_RIP);
    uint64_t len = vmread(VMCS_EXIT_INSTR_LEN);
    vmwrite(VMCS_GUEST_RIP, rip + len);
}

/* ===========================================================================
 * Guest CPU state emulation shared by the test and Linux exit handlers
 * ===========================================================================
 * RDMSR/WRMSR (the MSR bitmap intercepts every MSR), XSETBV (always exits)
 * and MOV CR/CLTS/LMSW exits. A write that exits has not been checked by
 * the CPU, so each value is checked here as the instruction would
 * (boot/include/boot/guest_cpu_policy.h) and refused with #GP. RIP is only
 * advanced when the instruction completes.
 */

/* Inject a hardware exception. With unrestricted guest in real mode
 * (CR0.PE=0) VM entry requires "deliver error code" to be 0. */
static void vmx_inject_hw_exception(uint8_t vector, bool has_ec, uint32_t ec)
{
    uint32_t info = VMX_INTR_INFO_VALID | VMX_INTR_TYPE_HW_EXCEPTION | vector;

    if (has_ec && (vmread(VMCS_GUEST_CR0) & GCP_CR0_PE)) {
        info |= VMX_INTR_INFO_ERROR_CODE_VALID;
        vmwrite(VMCS_ENTRY_EXCEPTION_ERRCODE, ec);
    }
    vmwrite(VMCS_ENTRY_INTR_INFO, info);
}

static void vmx_inject_gp(void)
{
    vmx_inject_hw_exception(13, true, 0);
}

static void vmx_inject_ud(void)
{
    vmx_inject_hw_exception(6, false, 0);
}

static unsigned vmx_guest_cpl(void)
{
    return (unsigned)((vmread(VMCS_GUEST_SS_ACCESS_RIGHTS) >> 5) & 3);
}

/* CR0/CR4 as the guest sees them: guest-owned bits from the real register,
 * host-owned (masked) bits from the read shadow. */
static uint64_t vmx_guest_cr0(void)
{
    uint64_t mask = vmread(VMCS_CR0_GUEST_HOST_MASK);
    return (vmread(VMCS_GUEST_CR0) & ~mask) |
           (vmread(VMCS_CR0_READ_SHADOW) & mask);
}

static uint64_t vmx_guest_cr4(void)
{
    uint64_t mask = vmread(VMCS_CR4_GUEST_HOST_MASK);
    return (vmread(VMCS_GUEST_CR4) & ~mask) |
           (vmread(VMCS_CR4_READ_SHADOW) & mask);
}

static bool vmx_guest_ia32e(void)
{
    return (vmread(VMCS_ENTRY_CTLS) & VMX_ENTRY_IA32E_MODE) != 0;
}

/* Guest EFER. Without the "load IA32_EFER" entry control the guest runs on
 * the host's EFER and only LMA/LME follow the IA-32e mode entry control. */
static uint64_t vmx_guest_efer(void)
{
    if (vmread(VMCS_ENTRY_CTLS) & VMX_ENTRY_LOAD_EFER)
        return vmread(VMCS_GUEST_EFER);
    return vmx_guest_ia32e() ? (GCP_EFER_LME | GCP_EFER_LMA) : 0;
}

static void vmx_set_guest_efer(uint64_t efer)
{
    if (vmread(VMCS_ENTRY_CTLS) & VMX_ENTRY_LOAD_EFER)
        vmwrite(VMCS_GUEST_EFER, efer);
}

static bool vmx_guest_long64(void)
{
    return vmx_guest_ia32e() &&
           (vmread(VMCS_GUEST_CS_ACCESS_RIGHTS) & (1u << 13));   /* CS.L */
}

static bool vmx_unrestricted_guest_on(void)
{
    return (vmread(VMCS_PROC_BASED_CTLS) & VMX_PROC_SECONDARY_CTLS) &&
           (vmread(VMCS_PROC_BASED_CTLS2) & VMX_PROC2_UNRESTRICTED_GUEST);
}

/* XCR0 state components the guest's CPUID does not offer (MPX, AMX): CPUID
 * 0DH hides them and XSETBV refuses them. */
#define VMX_GUEST_XCR0_HIDDEN \
    (GCP_XFEATURE_BNDREGS | GCP_XFEATURE_BNDCSR | GCP_XFEATURE_XTILE)

/* CPUID.1:EAX as the guest sees it. Both CPUID exit handlers report leaf
 * 1's EAX (family, model, stepping) unchanged from the host's. */
static uint32_t vmx_guest_cpuid1_eax(void)
{
    static uint32_t eax;

    if (!eax) {
        cpuid_regs_t r;
        cpuid(1, 0, &r);
        eax = r.eax;
    }
    return eax;
}

static bool vmx_msr_is_mtrr_range(uint32_t msr)
{
    return (msr >= 0x200 && msr <= 0x20F) ||   /* MTRR_PHYSBASE/MASK 0-7 */
           msr == 0x250 ||                     /* MTRR_FIX64K_00000 */
           msr == 0x258 || msr == 0x259 ||     /* MTRR_FIX16K_* */
           (msr >= 0x268 && msr <= 0x26F);     /* MTRR_FIX4K_* */
}

/* Guest MSR allow-list (the SVM handler's in vmexit.c, plus the Intel-only
 * IA32_PLATFORM_ID and IA32_DEBUGCTL). Anything not here gets #GP:
 * host-only and unvirtualized MSRs (SPEC_CTRL, ARCH_CAPABILITIES, the VMX
 * capability MSRs, perf counters, XSS, CET, ...) are neither readable nor
 * writable. The guest's CPUID hides each feature whose MSRs are refused
 * here (vmx_linux_handle_exit, VMX_EXIT_CPUID), so a #GP is what hardware
 * without the feature, or KVM, gives too: the Linux guest's own KVM probes
 * such MSRs with rdmsr_safe(). Returns false for #GP. */
static bool vmx_guest_rdmsr(vmx_vcpu_t *vcpu, uint32_t msr, uint64_t *value)
{
    /* With nested VMX: IA32_FEATURE_CONTROL and the VMX capability MSRs */
    int nested = nvmx_rdmsr(vcpu, msr, value);
    if (nested != 0)
        return nested > 0;

    switch (msr) {
    case GCP_MSR_EFER:          *value = vmx_guest_efer();                   return true;

    /* VMCS guest-state fields (loaded/saved by VM entry/exit). */
    case GCP_MSR_FS_BASE:       *value = vmread(VMCS_GUEST_FS_BASE);         return true;
    case GCP_MSR_GS_BASE:       *value = vmread(VMCS_GUEST_GS_BASE);         return true;
    case GCP_MSR_SYSENTER_CS:   *value = vmread(VMCS_GUEST_SYSENTER_CS);     return true;
    case GCP_MSR_SYSENTER_ESP:  *value = vmread(VMCS_GUEST_SYSENTER_ESP);    return true;
    case GCP_MSR_SYSENTER_EIP:  *value = vmread(VMCS_GUEST_SYSENTER_EIP);    return true;

    /* Switched through the VM-entry/exit MSR areas (Linux guest). */
    case GCP_MSR_STAR:          *value = vcpu->msr_star;                     return true;
    case GCP_MSR_LSTAR:         *value = vcpu->msr_lstar;                    return true;
    case GCP_MSR_CSTAR:         *value = vcpu->msr_cstar;                    return true;
    case GCP_MSR_SFMASK:        *value = vcpu->msr_sfmask;                   return true;
    case GCP_MSR_KERNEL_GS_BASE:*value = vcpu->msr_kernel_gs_base;           return true;
    case GCP_MSR_TSC_AUX:       *value = vcpu->msr_tsc_aux;                  return true;

    case GCP_MSR_TSC: {
        uint64_t tsc = rdtsc();
        if (vmread(VMCS_PROC_BASED_CTLS) & VMX_PROC_TSC_OFFSETTING)
            tsc += vmread(VMCS_TSC_OFFSET);
        *value = tsc;
        return true;
    }
    case GCP_MSR_PAT:
        *value = vcpu->msr_pat ? vcpu->msr_pat : GCP_PAT_DEFAULT;
        return true;
    case GCP_MSR_APIC_BASE:
        *value = vcpu->msr_apic_base ? vcpu->msr_apic_base : GCP_APIC_BASE_DEFAULT;
        return true;
    case GCP_MSR_MISC_ENABLE:
        *value = vcpu->msr_misc_enable ? vcpu->msr_misc_enable : 0x1; /* fast strings */
        return true;
    case GCP_MSR_MTRR_DEF_TYPE:
        *value = vcpu->msr_mtrr_def_type ? vcpu->msr_mtrr_def_type : 0x06; /* WB */
        return true;

    /* Read-only, fixed values. */
    case GCP_MSR_MTRRCAP:       *value = 0;   return true;  /* no var/fixed MTRRs, no WC */
    case GCP_MSR_MCG_CAP:       *value = 0;   return true;  /* no MCA banks */
    case GCP_MSR_MCG_STATUS:    *value = 0;   return true;
    case GCP_MSR_FEATURE_CONTROL:*value = 1;  return true;  /* locked, VMX off */
    case GCP_MSR_UCODE_REV:     *value = 0;   return true;  /* no microcode revision */
    case GCP_MSR_PLATFORM_ID:   *value = 0;   return true;  /* platform ID 0 (bits 52:50) */
    case GCP_MSR_DEBUGCTL:      *value = vmread(VMCS_GUEST_DEBUGCTL); return true;
    case GCP_MSR_TSC_ADJUST:    *value = 0;   return true;  /* never adjusted */

    default:
        if (vmx_msr_is_mtrr_range(msr)) {       /* MTRRCAP reports none */
            *value = 0;
            return true;
        }
        /* Uncore PMON of the guest's CPU model: an idle unit */
        if (gcp_uncore_pmon_msr(vmx_guest_cpuid1_eax(), msr)) {
            *value = 0;
            return true;
        }
        return false;
    }
}

static bool vmx_guest_wrmsr(vmx_vcpu_t *vcpu, uint32_t msr, uint64_t value)
{
    switch (msr) {
    case GCP_MSR_EFER: {
        uint64_t out;
        if (!gcp_efer_write(vmx_guest_efer(), value, vmx_guest_cr0(), &out))
            return false;
        /* LMA is unchanged, so the IA-32e mode entry control still
         * matches it. */
        vmx_set_guest_efer(out);
        return true;
    }

    case GCP_MSR_FS_BASE:
        if (!gcp_is_canonical(value)) return false;
        vmwrite(VMCS_GUEST_FS_BASE, value);
        return true;
    case GCP_MSR_GS_BASE:
        if (!gcp_is_canonical(value)) return false;
        vmwrite(VMCS_GUEST_GS_BASE, value);
        return true;
    case GCP_MSR_SYSENTER_CS:
        vmwrite(VMCS_GUEST_SYSENTER_CS, value & 0xFFFF);
        return true;
    case GCP_MSR_SYSENTER_ESP:
        if (!gcp_is_canonical(value)) return false;
        vmwrite(VMCS_GUEST_SYSENTER_ESP, value);
        return true;
    case GCP_MSR_SYSENTER_EIP:
        if (!gcp_is_canonical(value)) return false;
        vmwrite(VMCS_GUEST_SYSENTER_EIP, value);
        return true;

    case GCP_MSR_STAR:
        vcpu->msr_star = value;
        return true;
    case GCP_MSR_LSTAR:
        if (!gcp_is_canonical(value)) return false;
        if (vcpu->linux_guest && !vcpu->msr_lstar)
            kprintf("[LINUX] WRMSR LSTAR=0x%llx (syscall entry)\n",
                    (unsigned long long)value);
        vcpu->msr_lstar = value;
        return true;
    case GCP_MSR_CSTAR:
        if (!gcp_is_canonical(value)) return false;
        vcpu->msr_cstar = value;
        return true;
    case GCP_MSR_SFMASK:
        if (value >> 32) return false;
        vcpu->msr_sfmask = value;
        return true;
    case GCP_MSR_KERNEL_GS_BASE:
        if (!gcp_is_canonical(value)) return false;
        vcpu->msr_kernel_gs_base = value;
        return true;
    case GCP_MSR_TSC_AUX:
        if (value >> 32) return false;
        vcpu->msr_tsc_aux = value;
        return true;

    case GCP_MSR_TSC: {
        /* Guest TSC = host TSC + offset. */
        const vmx_caps_t *caps = vmx_get_caps();
        if (!(caps->proc_based_ctls_1 & VMX_PROC_TSC_OFFSETTING))
            return true;                        /* cannot offset: ignored */
        vmwrite(VMCS_TSC_OFFSET, value - rdtsc());
        vmwrite(VMCS_PROC_BASED_CTLS,
                vmread(VMCS_PROC_BASED_CTLS) | VMX_PROC_TSC_OFFSETTING);
        return true;
    }

    case GCP_MSR_PAT:
        if (!gcp_pat_valid(value)) return false;
        vcpu->msr_pat = value;                  /* stored; host PAT in use */
        if (vmread(VMCS_ENTRY_CTLS) & VMX_ENTRY_LOAD_PAT)
            vmwrite(VMCS_GUEST_PAT, value);
        return true;

    case GCP_MSR_APIC_BASE: {
        uint64_t cur = vcpu->msr_apic_base ? vcpu->msr_apic_base
                                           : GCP_APIC_BASE_DEFAULT;
        /* Reserved bits 7:0, 9 and above MAXPHYADDR; x2APIC (EXTD) is
         * hidden; the LAPIC is emulated only at 0xFEE00000, so a move is
         * refused instead of silently ignored. BSP is read-only. */
        if (value & (0xFFULL | (1ULL << 9) | gcp_phys_rsvd_mask()))
            return false;
        if (value & GCP_APIC_BASE_EXTD)
            return false;
        if ((value & ~0xFFFULL) != GCP_APIC_BASE_ADDR)
            return false;
        vcpu->msr_apic_base = (value & ~GCP_APIC_BASE_BSP) |
                              (cur & GCP_APIC_BASE_BSP);
        return true;
    }

    case GCP_MSR_MISC_ENABLE:
        vcpu->msr_misc_enable = value;          /* stored, no effect */
        return true;

    case GCP_MSR_DEBUGCTL: {
        /* VM entry loads it (the "load debug controls" entry control,
         * set in vmx_vmcs_init()) and VM exit saves it, then clears the
         * MSR: the guest runs with its BTF/bus-lock detection, the host
         * never does. */
        uint64_t out;
        if (!gcp_debugctl_write(value, gcp_host_caps()->bus_lock_detect, &out))
            return false;
        vmwrite(VMCS_GUEST_DEBUGCTL, out);
        return true;
    }

    case GCP_MSR_MTRR_DEF_TYPE:
        if (!gcp_mtrr_def_type_valid(value)) return false;
        vcpu->msr_mtrr_def_type = value;        /* stored, no effect */
        return true;

    case GCP_MSR_MCG_STATUS:
        return true;                            /* no MCA: ignored */
    case GCP_MSR_UCODE_REV:
        return true;                            /* Linux writes 0 before CPUID(1) */
    case GCP_MSR_TSC_ADJUST:
        return value == 0;                      /* adjusting is not emulated */

    case GCP_MSR_MTRRCAP:                       /* read-only */
    case GCP_MSR_MCG_CAP:                       /* read-only */
    case GCP_MSR_PLATFORM_ID:                   /* read-only */
    case GCP_MSR_FEATURE_CONTROL:               /* locked */
        return false;

    default:
        /* MTRRCAP reports no variable or fixed ranges; writes to them are
         * accepted and have no effect (the host's MTRRs are never touched).
         * The same for the uncore PMON MSRs of the guest's CPU model. */
        return vmx_msr_is_mtrr_range(msr) ||
               gcp_uncore_pmon_msr(vmx_guest_cpuid1_eax(), msr);
    }
}

/* RDMSR/WRMSR exit. Always resumes the guest (with #GP if refused). */
static void vmx_emulate_msr(vmx_vcpu_t *vcpu, bool is_write)
{
    uint32_t msr = (uint32_t)vcpu->rcx;
    bool ok;

    if (is_write) {
        uint64_t value = (vcpu->rax & 0xFFFFFFFFULL) |
                         ((vcpu->rdx & 0xFFFFFFFFULL) << 32);
        ok = vmx_guest_wrmsr(vcpu, msr, value);
    } else {
        uint64_t value = 0;
        ok = vmx_guest_rdmsr(vcpu, msr, &value);
        if (ok) {
            vcpu->rax = value & 0xFFFFFFFFULL;
            vcpu->rdx = value >> 32;
        }
    }

    if (!vcpu->linux_guest)
        kprintf("  [EXIT] %s MSR 0x%x%s\n", is_write ? "WRMSR" : "RDMSR",
                msr, ok ? "" : " not allowed -> #GP");

    if (!ok) {
        static unsigned int gp_logged;
        if (vcpu->linux_guest && gp_logged < 32) {
            gp_logged++;
            kprintf("[LINUX] %s MSR 0x%x not allowed -> #GP\n",
                    is_write ? "WRMSR" : "RDMSR", msr);
        }
        vmx_inject_gp();
        return;
    }
    vmx_skip_instruction();
}

/* XSETBV exit. The guest's XCR0 is kept in vcpu->xcr0 and loaded into the
 * hardware register before the next VM entry (guest_fpu_enter); the
 * hypervisor runs with CR4.OSXSAVE=0 (VM exit restores HOST_CR4) and uses
 * only x87/SSE, which do not depend on XCR0. */
static void vmx_emulate_xsetbv(vmx_vcpu_t *vcpu)
{
    uint32_t index = (uint32_t)vcpu->rcx;
    uint64_t value = (vcpu->rax & 0xFFFFFFFFULL) |
                     ((vcpu->rdx & 0xFFFFFFFFULL) << 32);

    if (!gcp_xsetbv_valid(index, value, ~VMX_GUEST_XCR0_HIDDEN,
                          vmx_guest_cpl())) {
        kprintf("%sXSETBV XCR%u=0x%llx invalid -> #GP\n",
                vcpu->linux_guest ? "[LINUX] " : "  [EXIT] ",
                index, (unsigned long long)value);
        vmx_inject_gp();
        return;
    }
    vcpu->xcr0 = value;
    if (!vcpu->linux_guest)
        kprintf("  [EXIT] XSETBV XCR0=0x%llx\n", (unsigned long long)value);
    vmx_skip_instruction();
}

/* Load a guest CR0 that passed gcp_cr0_write: the real CR0 gets the VMX
 * fixed bits (CR0_FIXED0 must be 1, CR0_FIXED1 clear bits must be 0; PE and
 * PG are exempt with unrestricted guest), the read shadow gets the guest's
 * value. Paging on/off with EFER.LME switches IA-32e mode. */
static void vmx_load_guest_cr0(vmx_vcpu_t *vcpu, uint64_t old_cr0,
                               uint64_t new_cr0)
{
    const vmx_caps_t *caps = vmx_get_caps();
    uint64_t fixed0 = caps->cr0_fixed0;
    uint64_t efer = vmx_guest_efer();

    if (vmx_unrestricted_guest_on())
        fixed0 &= ~(GCP_CR0_PE | GCP_CR0_PG);

    vmwrite(VMCS_GUEST_CR0, (new_cr0 | fixed0) & caps->cr0_fixed1);
    vmwrite(VMCS_CR0_READ_SHADOW, new_cr0);

    if ((new_cr0 & GCP_CR0_PG) && !(old_cr0 & GCP_CR0_PG) &&
        (efer & GCP_EFER_LME)) {
        vmx_set_guest_efer(efer | GCP_EFER_LMA);
        vmwrite(VMCS_ENTRY_CTLS,
                vmread(VMCS_ENTRY_CTLS) | VMX_ENTRY_IA32E_MODE);
        if (vcpu->linux_guest)
            kprintf("[LINUX] Long mode activated: EFER=0x%llx\n",
                    (unsigned long long)(efer | GCP_EFER_LMA));
    }
    if (!(new_cr0 & GCP_CR0_PG) && (old_cr0 & GCP_CR0_PG)) {
        vmx_set_guest_efer(efer & ~GCP_EFER_LMA);
        vmwrite(VMCS_ENTRY_CTLS,
                vmread(VMCS_ENTRY_CTLS) & ~(uint64_t)VMX_ENTRY_IA32E_MODE);
    }
}

/* MOV CR / CLTS / LMSW exit. Returns 0 to resume, -1 to stop the guest
 * (an access type the controls in use cannot produce). */
static int vmx_emulate_cr_access(vmx_vcpu_t *vcpu)
{
    uint64_t qual = vcpu->last_exit_qual;
    int cr_num = (int)(qual & 0xF);
    int access_type = (int)((qual >> 4) & 0x3);
    int reg_idx = (int)((qual >> 8) & 0xF);
    uint64_t cr0 = vmx_guest_cr0();
    uint64_t cr4 = vmx_guest_cr4();
    uint64_t efer = vmx_guest_efer();
    bool long64 = vmx_guest_long64();
    uint64_t *reg = vmx_get_reg(vcpu, reg_idx);
    bool ok = true;

    switch (access_type) {
    case 0: {                                   /* MOV to CR */
        uint64_t val = (reg_idx == 4) ? vmread(VMCS_GUEST_RSP)
                                      : (reg ? *reg : 0);
        if (!long64)
            val &= 0xFFFFFFFFULL;               /* 32-bit operand */

        switch (cr_num) {
        case 0: {
            uint64_t new_cr0;
            ok = gcp_cr0_write(cr0, val, efer, cr4, long64, &new_cr0) &&
                 nvmx_cr_write_ok(vcpu, 0, new_cr0);
            if (ok)
                vmx_load_guest_cr0(vcpu, cr0, new_cr0);
            break;
        }
        case 3: {
            uint64_t new_cr3;
            ok = gcp_cr3_write(val, efer, cr4, &new_cr3);
            if (ok)
                vmwrite(VMCS_GUEST_CR3, new_cr3);
            break;
        }
        case 4: {
            const vmx_caps_t *caps = vmx_get_caps();
            ok = gcp_cr4_write(cr4, val, efer, vmread(VMCS_GUEST_CR3),
                               gcp_host_caps()->cr4_supported |
                               nvmx_cr4_allowed(vcpu)) &&
                 nvmx_cr_write_ok(vcpu, 4, val);
            if (ok) {
                /* CR4_FIXED0 (VMXE) is set in the real CR4 and hidden by
                 * the shadow; the guest may set VMXE only with nested VMX
                 * (and in VMX operation may not clear it). */
                vmwrite(VMCS_GUEST_CR4, (val | caps->cr4_fixed0) &
                                        caps->cr4_fixed1);
                vmwrite(VMCS_CR4_READ_SHADOW, val);
            }
            break;
        }
        case 8:
            /* TPR: bits 63:4 reserved. The TPR is not emulated here (the
             * guest's LAPIC TPR is the MMIO register). */
            ok = (val & ~0xFULL) == 0;
            break;
        default:
            kprintf("%sMOV to CR%d exit - stopping guest\n",
                    vcpu->linux_guest ? "[LINUX] " : "  [EXIT] ", cr_num);
            return -1;
        }
        if (!ok) {
            kprintf("%sMOV CR%d, 0x%llx invalid -> #GP\n",
                    vcpu->linux_guest ? "[LINUX] " : "  [EXIT] ",
                    cr_num, (unsigned long long)val);
        }
        break;
    }
    case 1: {                                   /* MOV from CR */
        uint64_t val;
        switch (cr_num) {
        case 0: val = cr0; break;
        case 3: val = vmread(VMCS_GUEST_CR3); break;
        case 4: val = cr4; break;
        case 8: val = 0; break;
        default:
            kprintf("%sMOV from CR%d exit - stopping guest\n",
                    vcpu->linux_guest ? "[LINUX] " : "  [EXIT] ", cr_num);
            return -1;
        }
        if (reg_idx == 4)
            vmwrite(VMCS_GUEST_RSP, val);
        else if (reg)
            *reg = val;
        break;
    }
    case 2: {                                   /* CLTS */
        uint64_t new_cr0;
        ok = gcp_cr0_write(cr0, cr0 & ~GCP_CR0_TS, efer, cr4, long64,
                           &new_cr0) && nvmx_cr_write_ok(vcpu, 0, new_cr0);
        if (ok)
            vmx_load_guest_cr0(vcpu, cr0, new_cr0);
        break;
    }
    case 3: {                                   /* LMSW */
        /* Loads CR0[3:0] from the source operand (exit qualification
         * bits 31:16); it can set PE but never clear it. */
        uint64_t src = (qual >> 16) & 0xF;
        uint64_t new_cr0;
        ok = gcp_cr0_write(cr0, (cr0 & ~0xFULL) | src | (cr0 & GCP_CR0_PE),
                           efer, cr4, long64, &new_cr0) &&
             nvmx_cr_write_ok(vcpu, 0, new_cr0);
        if (ok)
            vmx_load_guest_cr0(vcpu, cr0, new_cr0);
        break;
    }
    }

    if (!ok) {
        vmx_inject_gp();
        return 0;
    }
    vmx_skip_instruction();
    return 0;
}

/* Interrupts for a nested-VMX L1 (VMX Tests 27, 28): the guest's OUT of
 * (target << 8) | vector to this port raises the vector for vCPU
 * g_test_ipi_vcpu[target] (target 0: the vCPU itself). The run loop
 * delivers it while that vCPU runs L2 (nvmx_l1_interrupt); an L1 of these
 * tests has IF=0, so until then it stays pending. */
#define VMX_TEST_IPI_PORT   0x5F0
static vmx_vcpu_t *g_test_ipi_vcpu[4];
static struct { vmx_vcpu_t *vcpu; int vector; } g_test_irq[4];

static void vmx_test_ipi(vmx_vcpu_t *from, uint16_t value)
{
    unsigned target = (value >> 8) & 3;
    vmx_vcpu_t *to = target ? g_test_ipi_vcpu[target] : from;

    for (unsigned i = 0; to && i < 4; i++) {
        if (!g_test_irq[i].vcpu) {
            g_test_irq[i].vcpu = to;
            g_test_irq[i].vector = value & 0xFF;
            return;
        }
    }
    kprintf("  [IPI] vector 0x%x to vCPU %u dropped\n", value & 0xFF, target);
}

/* nvmx_l1_interrupt()'s @take for a g_test_irq slot. */
static int vmx_test_irq_take(void *ctx)
{
    int *vector = ctx;
    int v = *vector;
    *vector = -1;
    return v;
}

/* Before a VM entry of @vcpu: a pending test interrupt while it runs L2. */
static void vmx_test_irq_deliver(vmx_vcpu_t *vcpu)
{
    for (unsigned i = 0; i < 4; i++) {
        if (g_test_irq[i].vcpu != vcpu || !nvmx_in_l2(vcpu))
            continue;
        nvmx_l1_interrupt(vcpu, vmx_test_irq_take, &g_test_irq[i].vector);
        if (g_test_irq[i].vector < 0)
            g_test_irq[i].vcpu = NULL;
    }
}

/**
 * Handle a single VMX exit for test guests
 */
static int vmx_test_handle_exit(vmx_vcpu_t *vcpu)
{
    uint32_t reason = vcpu->last_exit_reason & 0xFFFF;

    g_vmx_stats.total_exits++;

    /* Nested VMX: an exit while L2 runs is reflected to L1 or handled
     * there; what is left (external interrupts, ports and MSRs L1 does
     * not intercept, ...) is handled below on VMCS02. */
    if (nvmx_in_l2(vcpu)) {
        int r = nvmx_handle_l2_exit(vcpu);
        if (r == NVMX_RES_CONTINUE)
            return VMX_TEST_CONTINUE;
        if (r == NVMX_RES_ERROR)
            return VMX_TEST_ERROR;
        if (r == NVMX_RES_MMIO)
            return vmx_handle_l2_mmio(vcpu);
    }

    switch (reason) {
    case VMX_EXIT_HLT:
        g_vmx_stats.hlt_exits++;
        kprintf("  [EXIT] HLT at RIP=0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_RIP));
        return VMX_TEST_HALT;

    case VMX_EXIT_CPUID: {
        g_vmx_stats.cpuid_exits++;
        uint32_t leaf = (uint32_t)vcpu->rax;
        uint32_t subleaf = (uint32_t)vcpu->rcx;

        if (!g_vmx_quiet)
            kprintf("  [EXIT] CPUID leaf=0x%x subleaf=0x%x",
                    leaf, subleaf);

        cpuid_regs_t regs;
        cpuid(leaf, subleaf, &regs);

        /* VMX is advertised only to a guest that has nested VMX. */
        if (leaf == 1) {
            if (nvmx_cpuid_vmx(vcpu))
                regs.ecx |= (1u << 5);
            else
                regs.ecx &= ~(1u << 5);
        }

        vcpu->rax = regs.eax;
        vcpu->rbx = regs.ebx;
        vcpu->rcx = regs.ecx;
        vcpu->rdx = regs.edx;

        if (!g_vmx_quiet)
            kprintf(" -> EAX=0x%x\n", regs.eax);

        vmx_skip_instruction();
        return VMX_TEST_CONTINUE;
    }

    case VMX_EXIT_VMCALL:
        g_vmx_stats.vmcall_exits++;
        /* In VMX operation VMCALL is L1's VMX instruction (VMfail). */
        if (nvmx_handle_l1_exit(vcpu, reason) == NVMX_RES_CONTINUE)
            return VMX_TEST_CONTINUE;
        if (!g_vmx_quiet)
            kprintf("  [EXIT] VMCALL hypercall=0x%x\n", (uint32_t)vcpu->rax);
        if (vcpu->rax == 1) {
            kprintf("  [HYPERCALL] Guest requested exit\n");
            return VMX_TEST_HYPERCALL_EXIT;
        }
        vmx_skip_instruction();
        return VMX_TEST_CONTINUE;

    case VMX_EXIT_IO_INSTR: {
        g_vmx_stats.io_exits++;
        uint64_t qual = vcpu->last_exit_qual;
        uint16_t port = (uint16_t)((qual >> 16) & 0xFFFF);
        uint8_t size = (uint8_t)((qual & 0x7) + 1);
        bool is_out = !(qual & (1ULL << 3));

        if (is_out && port == VMX_TEST_IPI_PORT) {
            vmx_test_ipi(vcpu, (uint16_t)vcpu->rax);
        } else if (is_out) {
            if (!g_vmx_quiet)
                kprintf("  [EXIT] OUT port=0x%x size=%u\n", port, size);
            uint64_t mask = (size < 4) ? ((1ULL << (size * 8)) - 1) : 0xFFFFFFFF;
            uint32_t value = (uint32_t)(vcpu->rax & mask);
            pio_write(NULL, port, value, size);
        } else {
            if (!g_vmx_quiet)
                kprintf("  [EXIT] IN port=0x%x size=%u\n", port, size);
            uint32_t value = pio_read(NULL, port, size);
            uint64_t mask = (size < 4) ? ((1ULL << (size * 8)) - 1) : 0xFFFFFFFF;
            vcpu->rax = (vcpu->rax & ~mask) | (value & mask);
        }

        vmx_skip_instruction();

        /* Check if PIO handler requested an interrupt injection */
        int pending_vec = device_get_pending_irq();
        if (pending_vec >= 0) {
            vmwrite(VMCS_ENTRY_INTR_INFO,
                    VMX_INTR_INFO_INTERRUPT((uint8_t)pending_vec));
            kprintf("  [IRQ] Injecting vector 0x%x\n", pending_vec);
        }

        return VMX_TEST_CONTINUE;
    }

    case VMX_EXIT_CR_ACCESS:
        g_vmx_stats.cr_exits++;
        return vmx_emulate_cr_access(vcpu) == 0 ? VMX_TEST_CONTINUE
                                                : VMX_TEST_ERROR;

    case VMX_EXIT_RDMSR:
    case VMX_EXIT_WRMSR:
        vmx_emulate_msr(vcpu, reason == VMX_EXIT_WRMSR);
        return VMX_TEST_CONTINUE;

    case VMX_EXIT_XSETBV:
        vmx_emulate_xsetbv(vcpu);
        return VMX_TEST_CONTINUE;

    /* VMX instructions: emulated with nested VMX, #UD without (CPUID does
     * not report VMX then). */
    case VMX_EXIT_VMCLEAR:
    case VMX_EXIT_VMLAUNCH:
    case VMX_EXIT_VMPTRLD:
    case VMX_EXIT_VMPTRST:
    case VMX_EXIT_VMREAD:
    case VMX_EXIT_VMRESUME:
    case VMX_EXIT_VMWRITE:
    case VMX_EXIT_VMXOFF:
    case VMX_EXIT_VMXON:
    case VMX_EXIT_INVEPT:
    case VMX_EXIT_INVVPID: {
        int r = nvmx_handle_l1_exit(vcpu, reason);
        if (r == NVMX_RES_ERROR)
            return VMX_TEST_ERROR;
        if (r == NVMX_RES_NOT_MINE) {
            kprintf("  [EXIT] VMX instruction (reason %u) without nested VMX -> #UD\n",
                    reason);
            vmx_inject_ud();
        }
        return VMX_TEST_CONTINUE;
    }

    case 0: {
        /* Exception or NMI — read VM-exit interruption info for details */
        uint64_t intr_info = vmread(VMCS_EXIT_INTR_INFO);
        uint32_t vector = intr_info & VMX_INTR_INFO_VECTOR_MASK;
        uint32_t type = (intr_info & VMX_INTR_INFO_TYPE_MASK) >> VMX_INTR_INFO_TYPE_SHIFT;
        const char *type_str = (type == 0) ? "ExtIntr" :
                               (type == 2) ? "NMI" :
                               (type == 3) ? "HW_Exception" :
                               (type == 6) ? "SW_Exception" : "Unknown";
        kprintf("  [EXIT] Exception/NMI: vector=%u type=%s info=0x%x at RIP=0x%llx\n",
                vector, type_str, (uint32_t)intr_info,
                (unsigned long long)vmread(VMCS_GUEST_RIP));

        /* If it's an NMI (vector 2, type NMI), we can safely continue */
        if (type == 2) {
            return VMX_TEST_CONTINUE;
        }
        return VMX_TEST_ERROR;
    }

    case 1: {
        /* External interrupt — acknowledge and continue */
        kprintf("  [EXIT] External interrupt at RIP=0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_RIP));
        return VMX_TEST_CONTINUE;
    }

    case VMX_EXIT_EPT_VIOLATION: {
        /* EPT violation — try MMIO dispatch */
        uint64_t gpa = vmread(VMCS_GUEST_PHYS_ADDR);
        if (!g_vmx_quiet)
            kprintf("  [EXIT] EPT violation at GPA=0x%llx RIP=0x%llx\n",
                    (unsigned long long)gpa,
                    (unsigned long long)vmread(VMCS_GUEST_RIP));
        return vmx_handle_ept_mmio(vcpu, gpa);
    }

    default:
        kprintf("  [EXIT] Unhandled reason %u (%s) at RIP=0x%llx\n",
                reason, vmx_exit_name(reason),
                (unsigned long long)vmread(VMCS_GUEST_RIP));
        return VMX_TEST_ERROR;
    }
}

/**
 * Run a VMX guest in a loop with inline VMLAUNCH/VMRESUME
 *
 * Key design: We store the gprs pointer in a static variable
 * (g_current_gprs) so it survives the VM exit. After VM exit,
 * all GPRs contain guest values, but g_current_gprs is accessible
 * via RIP-relative addressing since HOST_RIP points to our code.
 */
static int vmx_run_guest_at(vmx_vcpu_t *vcpu, const uint8_t *code,
                            size_t code_size, uint64_t entry_rip,
                            int max_exits)
{
    int result;
    int exit_count = 0;

    /* Make VMCS current */
    if (vmx_vmptrld(vcpu->vmcs_pa) != 0) {
        kprintf("  VMPTRLD failed!\n");
        return VMX_TEST_ERROR;
    }

    /* Write EPTP — required for unrestricted guest mode */
    vmwrite(VMCS_EPTP, g_eptp);

    /* Clear exception bitmap — don't intercept any exceptions */
    vmwrite(VMCS_EXCEPTION_BITMAP, 0);

    /* Copy guest code to physical 0x7C00 (NULL: the caller placed it) */
    if (code)
        memcpy((void *)GUEST_CODE_ADDR, code, code_size);

    /* Set guest entry point (a paged guest may map 0x7C00 elsewhere) */
    vmwrite(VMCS_GUEST_RIP, entry_rip);
    vmwrite(VMCS_GUEST_RSP, GUEST_STACK_ADDR);

    kprintf("\n--- Starting Guest Execution ---\n");
    kprintf("Initial RIP: 0x%llx, RSP: 0x%x\n",
            (unsigned long long)entry_rip, GUEST_STACK_ADDR);

    /* Set up gprs pointer in static variable for use after VM exit */
    uint64_t *gprs = (uint64_t *)&vcpu->rax;
    g_current_gprs = gprs;

    while (exit_count < max_exits) {
        long entry_result;
        vmx_test_irq_deliver(vcpu);
        /* VMCS01's, or VMCS02's while a nested guest (L2) runs */
        bool *launched_p = nvmx_launched_flag(vcpu);
        nvmx_prepare_entry(vcpu);

        if (!vcpu->fpu_area && !(vcpu->fpu_area = guest_fpu_alloc())) {
            kprintf("  no memory for the guest FPU state\n");
            return VMX_TEST_ERROR;
        }

        /* Side channels: IBPB on vCPU switch, L1D flush (L1TF) or VERW
         * (MDS) */
        mitigations_on_vmentry(vcpu, true);

        /* The guest's x87/SSE/AVX state and XCR0 (VM entry switches
         * neither). Interrupts stay off from here to the exit, which
         * clears RFLAGS.IF anyway: a handler would run SSE code on the
         * guest's registers. External interrupts still exit the guest. */
        __asm__ volatile("cli" ::: "memory");
        guest_fpu_enter(vcpu->fpu_area, vcpu->xcr0);

        if (!*launched_p) {
            __asm__ __volatile__ (
                /* Save callee-saved regs */
                "push %%rbx\n\t"
                "push %%rbp\n\t"
                "push %%r12\n\t"
                "push %%r13\n\t"
                "push %%r14\n\t"
                "push %%r15\n\t"
                /* The guest GPR array pointer first: the compiler may have put
                 * it in RBX, which the HOST_RSP/HOST_RIP writes below use. */
                "mov %[gprs_addr], %%r15\n\t"

                /* Set HOST_RSP to current RSP */
                "mov $0x6C14, %%rbx\n\t"
                "mov %%rsp, %%rax\n\t"
                "vmwrite %%rax, %%rbx\n\t"

                /* Set HOST_RIP to vmexit_return label */
                "lea 1f(%%rip), %%rax\n\t"
                "mov $0x6C16, %%rbx\n\t"
                "vmwrite %%rax, %%rbx\n\t"

                /* Load guest GPRs */
                "mov 0(%%r15), %%rax\n\t"
                "mov 8(%%r15), %%rbx\n\t"
                "mov 16(%%r15), %%rcx\n\t"
                "mov 24(%%r15), %%rdx\n\t"
                "mov 32(%%r15), %%rsi\n\t"
                "mov 40(%%r15), %%rdi\n\t"
                "mov 48(%%r15), %%rbp\n\t"
                "mov 64(%%r15), %%r8\n\t"
                "mov 72(%%r15), %%r9\n\t"
                "mov 80(%%r15), %%r10\n\t"
                "mov 88(%%r15), %%r11\n\t"
                "mov 96(%%r15), %%r12\n\t"
                "mov 104(%%r15), %%r13\n\t"
                "mov 112(%%r15), %%r14\n\t"
                "mov 120(%%r15), %%r15\n\t"

                "vmlaunch\n\t"

                /* VMLAUNCH failed — CF or ZF set */
                "jmp 3f\n\t"

                /* ========================================
                 * VM EXIT HANDLER (HOST_RIP target)
                 * RSP = HOST_RSP, all GPRs = guest values
                 * ========================================
                 */
                "1:\n\t"
                QV_VMEXIT_RETURN_HYGIENE
                /* Save guest RAX, then load gprs ptr from static var */
                "push %%rax\n\t"
                "mov %[gprs_mem], %%rax\n\t"

                /* Save remaining guest GPRs via gprs pointer */
                "mov %%rbx, 8(%%rax)\n\t"
                "mov %%rcx, 16(%%rax)\n\t"
                "mov %%rdx, 24(%%rax)\n\t"
                "mov %%rsi, 32(%%rax)\n\t"
                "mov %%rdi, 40(%%rax)\n\t"
                "mov %%rbp, 48(%%rax)\n\t"
                "mov %%r8, 64(%%rax)\n\t"
                "mov %%r9, 72(%%rax)\n\t"
                "mov %%r10, 80(%%rax)\n\t"
                "mov %%r11, 88(%%rax)\n\t"
                "mov %%r12, 96(%%rax)\n\t"
                "mov %%r13, 104(%%rax)\n\t"
                "mov %%r14, 112(%%rax)\n\t"
                "mov %%r15, 120(%%rax)\n\t"

                /* Save guest RAX (was pushed onto stack) */
                "pop %%rbx\n\t"
                "mov %%rbx, 0(%%rax)\n\t"

                /* Signal success via RAX (survives pops) */
                "xor %%eax, %%eax\n\t"
                "jmp 2f\n\t"

                /* VMLAUNCH failure */
                "3:\n\t"
                "mov $-1, %%rax\n\t"

                /* Common exit: restore callee-saved regs, then set result */
                "2:\n\t"
                "pop %%r15\n\t"
                "pop %%r14\n\t"
                "pop %%r13\n\t"
                "pop %%r12\n\t"
                "pop %%rbp\n\t"
                "pop %%rbx\n\t"
                /* Now assign result — pops cannot clobber RAX */
                "mov %%rax, %[result]\n\t"

                : [result] "=&r" (entry_result)
                : [gprs_addr] "r" (gprs),
                  [gprs_mem] "m" (g_current_gprs)
                : "rax", "rcx", "rdx", "rsi", "rdi",
                  "r8", "r9", "r10", "r11", "memory", "cc"
            );
            if (entry_result == 0)
                *launched_p = true;
        } else {
            __asm__ __volatile__ (
                "push %%rbx\n\t"
                "push %%rbp\n\t"
                "push %%r12\n\t"
                "push %%r13\n\t"
                "push %%r14\n\t"
                "push %%r15\n\t"
                /* The guest GPR array pointer first: the compiler may have put
                 * it in RBX, which the HOST_RSP/HOST_RIP writes below use. */
                "mov %[gprs_addr], %%r15\n\t"

                /* Set HOST_RSP */
                "mov $0x6C14, %%rbx\n\t"
                "mov %%rsp, %%rax\n\t"
                "vmwrite %%rax, %%rbx\n\t"

                /* Set HOST_RIP */
                "lea 1f(%%rip), %%rax\n\t"
                "mov $0x6C16, %%rbx\n\t"
                "vmwrite %%rax, %%rbx\n\t"

                /* Load guest GPRs */
                "mov 0(%%r15), %%rax\n\t"
                "mov 8(%%r15), %%rbx\n\t"
                "mov 16(%%r15), %%rcx\n\t"
                "mov 24(%%r15), %%rdx\n\t"
                "mov 32(%%r15), %%rsi\n\t"
                "mov 40(%%r15), %%rdi\n\t"
                "mov 48(%%r15), %%rbp\n\t"
                "mov 64(%%r15), %%r8\n\t"
                "mov 72(%%r15), %%r9\n\t"
                "mov 80(%%r15), %%r10\n\t"
                "mov 88(%%r15), %%r11\n\t"
                "mov 96(%%r15), %%r12\n\t"
                "mov 104(%%r15), %%r13\n\t"
                "mov 112(%%r15), %%r14\n\t"
                "mov 120(%%r15), %%r15\n\t"

                "vmresume\n\t"

                /* VMRESUME failed */
                "jmp 3f\n\t"

                /* VM exit handler */
                "1:\n\t"
                QV_VMEXIT_RETURN_HYGIENE
                "push %%rax\n\t"
                "mov %[gprs_mem], %%rax\n\t"

                "mov %%rbx, 8(%%rax)\n\t"
                "mov %%rcx, 16(%%rax)\n\t"
                "mov %%rdx, 24(%%rax)\n\t"
                "mov %%rsi, 32(%%rax)\n\t"
                "mov %%rdi, 40(%%rax)\n\t"
                "mov %%rbp, 48(%%rax)\n\t"
                "mov %%r8, 64(%%rax)\n\t"
                "mov %%r9, 72(%%rax)\n\t"
                "mov %%r10, 80(%%rax)\n\t"
                "mov %%r11, 88(%%rax)\n\t"
                "mov %%r12, 96(%%rax)\n\t"
                "mov %%r13, 104(%%rax)\n\t"
                "mov %%r14, 112(%%rax)\n\t"
                "mov %%r15, 120(%%rax)\n\t"

                "pop %%rbx\n\t"
                "mov %%rbx, 0(%%rax)\n\t"

                /* Signal success via RAX (survives pops) */
                "xor %%eax, %%eax\n\t"
                "jmp 2f\n\t"

                "3:\n\t"
                "mov $-1, %%rax\n\t"

                /* Common exit: restore callee-saved regs, then set result */
                "2:\n\t"
                "pop %%r15\n\t"
                "pop %%r14\n\t"
                "pop %%r13\n\t"
                "pop %%r12\n\t"
                "pop %%rbp\n\t"
                "pop %%rbx\n\t"
                /* Now assign result — pops cannot clobber RAX */
                "mov %%rax, %[result]\n\t"

                : [result] "=&r" (entry_result)
                : [gprs_addr] "r" (gprs),
                  [gprs_mem] "m" (g_current_gprs)
                : "rax", "rcx", "rdx", "rsi", "rdi",
                  "r8", "r9", "r10", "r11", "memory", "cc"
            );
        }

        /* First thing after the exit (or failed entry): save the guest's
         * FPU state and reset the registers, then the host SPEC_CTRL */
        guest_fpu_exit(vcpu->fpu_area);
        mitigations_on_vmexit();

        if (entry_result < 0) {
            if (nvmx_in_l2(vcpu)) {
                /* Entering L2 failed: L1's VMLAUNCH/VMRESUME fails */
                nvmx_entry_failed(vcpu);
                exit_count++;
                continue;
            }
            uint64_t err = vmread(0x4400); /* VM_INSTRUCTION_ERROR */
            kprintf("  VM entry FAILED! Error %llu\n",
                    (unsigned long long)err);
            return VMX_TEST_ERROR;
        }

        /* Read exit info — VMCS is still current after VM exit */
        vcpu->last_exit_reason = (uint32_t)vmread(VMCS_EXIT_REASON);
        vcpu->last_exit_qual = vmread(VMCS_EXIT_QUALIFICATION);
        exit_count++;

        if (!g_vmx_quiet)
            kprintf("[Exit %d] Code: 0x%x (%s)\n",
                exit_count,
                vcpu->last_exit_reason & 0xFFFF,
                vmx_exit_name(vcpu->last_exit_reason & 0xFFFF));

        result = vmx_test_handle_exit(vcpu);
        if (result != VMX_TEST_CONTINUE)
            break;
    }

    if (exit_count >= max_exits && result == VMX_TEST_CONTINUE) {
        kprintf("Maximum exit count reached (%d)\n", max_exits);
        result = VMX_TEST_ERROR;
    }

    kprintf("--- Guest Stopped: %s (after %d exits) ---\n\n",
            result == VMX_TEST_HALT ? "HLT" :
            result == VMX_TEST_HYPERCALL_EXIT ? "HYPERCALL_EXIT" :
            result == VMX_TEST_ERROR ? "ERROR" : "UNKNOWN",
            exit_count);

    return result;
}

static int vmx_run_guest(vmx_vcpu_t *vcpu, const uint8_t *code,
                          size_t code_size, int max_exits)
{
    return vmx_run_guest_at(vcpu, code, code_size, GUEST_CODE_ADDR, max_exits);
}

/* ===========================================================================
 * Individual Tests
 * ===========================================================================
 */

static int vmx_test_hlt(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 1: HLT Guest\n");
    kprintf("========================================\n");

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    int result = vmx_run_guest(vcpu, guest_code_hlt,
                                sizeof(guest_code_hlt), 10);

    bool passed = (result == VMX_TEST_HALT);
    kprintf("Test 1 %s: Guest %s as expected\n",
            passed ? "PASSED" : "FAILED",
            passed ? "halted" : "did not halt");

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

static int vmx_test_cpuid(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 2: CPUID Guest\n");
    kprintf("========================================\n");

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    uint64_t saved_cpuid = g_vmx_stats.cpuid_exits;
    int result = vmx_run_guest(vcpu, guest_code_cpuid,
                                sizeof(guest_code_cpuid), 20);

    uint64_t cpuid_count = g_vmx_stats.cpuid_exits - saved_cpuid;
    bool passed = (result == VMX_TEST_HALT) && (cpuid_count >= 2);
    kprintf("Test 2 %s: %llu CPUID exits observed\n",
            passed ? "PASSED" : "FAILED",
            (unsigned long long)cpuid_count);

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

static int vmx_test_vmcall(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 3: VMCALL (Hypercall) Guest\n");
    kprintf("========================================\n");

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    int result = vmx_run_guest(vcpu, guest_code_vmcall,
                                sizeof(guest_code_vmcall), 10);

    bool passed = (result == VMX_TEST_HYPERCALL_EXIT);
    kprintf("Test 3 %s: Guest %s via hypercall\n",
            passed ? "PASSED" : "FAILED",
            passed ? "exited" : "did not exit");

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

static int vmx_test_io(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 4: I/O Port Guest\n");
    kprintf("========================================\n");

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    uint64_t saved_io = g_vmx_stats.io_exits;
    int result = vmx_run_guest(vcpu, guest_code_io,
                                sizeof(guest_code_io), 10);

    uint64_t io_count = g_vmx_stats.io_exits - saved_io;
    bool passed = (result == VMX_TEST_HALT) && (io_count >= 2);
    kprintf("Test 4 %s: %llu I/O exits observed\n",
            passed ? "PASSED" : "FAILED",
            (unsigned long long)io_count);

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/* Round-trip benchmark guests for the other hot exit paths (real mode):
 * 1000 exits of one kind, then HLT. Hypercall: VMCALL with RAX=3 (no-op).
 * PIO: OUT to port 0x80 (POST code, a registered no-op). MMIO: a 32-bit
 * load from the MMIO test device at 0xA00000 in big real mode (EPT
 * violation -> decode -> dispatch), as in VMX test 7. */
static const uint8_t guest_code_bench_vmcall[] = {
    0xBE, 0xE8, 0x03,                    /* MOV SI, 1000 */
    /* loop: (offset 3) */
    0x66, 0xB8, 0x03, 0x00, 0x00, 0x00,  /* MOV EAX, 3 */
    0x0F, 0x01, 0xC1,                    /* VMCALL */
    0x4E,                                /* DEC SI */
    0x75, 0xF4,                          /* JNZ loop */
    0xF4,                                /* HLT */
};
static const uint8_t guest_code_bench_pio[] = {
    0xBE, 0xE8, 0x03,                    /* MOV SI, 1000 */
    /* loop: (offset 3) */
    0xE6, 0x80,                          /* OUT 0x80, AL */
    0x4E,                                /* DEC SI */
    0x75, 0xFB,                          /* JNZ loop */
    0xF4,                                /* HLT */
};
static const uint8_t guest_code_bench_mmio[] = {
    0xBE, 0xE8, 0x03,                    /* MOV SI, 1000 */
    /* loop: (offset 3) */
    0x67, 0x66, 0xA1, 0x00, 0x00, 0xA0, 0x00, /* mov eax, [0x00A00000] */
    0x4E,                                /* DEC SI */
    0x75, 0xF6,                          /* JNZ loop */
    0xF4,                                /* HLT */
};

static int vmx_bench_one(const char *what, const uint8_t *code, size_t size, bool big_real)
{
    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }
    if (big_real) {
        /* 4 GiB data segment limits, as in VMX test 7. */
        vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_DS_ACCESS_RIGHTS, 0x8093);
        vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_ES_ACCESS_RIGHTS, 0x8093);
    }
    g_vmx_quiet = true;
    uint64_t r0 = qv_returns();
    uint64_t t0 = rdtsc();
    int result = vmx_run_guest(vcpu, code, size, EXIT_BENCH_ITERATIONS + 10);
    uint64_t cycles = rdtsc() - t0;
    uint64_t returns = qv_returns() - r0;
    g_vmx_quiet = false;
    vmx_vcpu_destroy(vcpu);

    bool passed = (result == VMX_TEST_HALT);
    if (passed) {
        kprintf("[BENCH] vmx_%s_exit_roundtrip_cycles=%llu (avg of %d exits, TSC)\n", what,
                (unsigned long long)(cycles / EXIT_BENCH_ITERATIONS), EXIT_BENCH_ITERATIONS);
        QV_REPORT_RETURNS("vmx", what, returns, EXIT_BENCH_ITERATIONS);
    }
    kprintf("Benchmark vmx %s %s\n", what, passed ? "PASSED" : "FAILED");
    return passed ? 0 : -1;
}

static int vmx_bench_exit_paths(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Benchmark: hypercall, PIO, MMIO round trips\n");
    kprintf("========================================\n");
    int failures = 0;
    if (vmx_bench_one("hypercall", guest_code_bench_vmcall,
                      sizeof(guest_code_bench_vmcall), false) != 0)
        failures++;
    if (vmx_bench_one("pio", guest_code_bench_pio,
                      sizeof(guest_code_bench_pio), false) != 0)
        failures++;
    if (vmx_bench_one("mmio", guest_code_bench_mmio,
                      sizeof(guest_code_bench_mmio), true) != 0)
        failures++;
    mitigations_bench_ibpb();
    return failures ? -1 : 0;
}

/* Benchmark: CPUID exit round trip, averaged over 1000 exits. Real
 * numbers only on real hardware. */
static int vmx_bench_exit_latency(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Benchmark: CPUID exit round trip\n");
    kprintf("========================================\n");

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    uint64_t saved_cpuid = g_vmx_stats.cpuid_exits;
    g_vmx_quiet = true;
    uint64_t r0 = qv_returns();
    uint64_t t0 = rdtsc();
    int result = vmx_run_guest(vcpu, guest_code_exit_bench,
                               sizeof(guest_code_exit_bench), EXIT_BENCH_ITERATIONS + 10);
    uint64_t cycles = rdtsc() - t0;
    uint64_t returns = qv_returns() - r0;
    g_vmx_quiet = false;
    uint64_t exits = g_vmx_stats.cpuid_exits - saved_cpuid;

    bool passed = (result == VMX_TEST_HALT) && exits == EXIT_BENCH_ITERATIONS;
    if (passed) {
        kprintf("[BENCH] vmx_cpuid_exit_roundtrip_cycles=%llu (avg of %d exits, TSC)\n",
                (unsigned long long)(cycles / EXIT_BENCH_ITERATIONS), EXIT_BENCH_ITERATIONS);
        QV_REPORT_RETURNS("vmx", "cpuid", returns, EXIT_BENCH_ITERATIONS);
    }
    kprintf("Benchmark %s (%llu CPUID exits)\n", passed ? "PASSED" : "FAILED",
            (unsigned long long)exits);
    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

static int vmx_test_loop(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 5: Loop Guest (5 CPUID calls)\n");
    kprintf("========================================\n");

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    uint64_t saved_cpuid = g_vmx_stats.cpuid_exits;
    int result = vmx_run_guest(vcpu, guest_code_loop,
                                sizeof(guest_code_loop), 50);

    uint64_t cpuid_count = g_vmx_stats.cpuid_exits - saved_cpuid;
    bool passed = (result == VMX_TEST_HALT) && (cpuid_count == 5);
    kprintf("Test 5 %s: %llu CPUID exits (expected 5)\n",
            passed ? "PASSED" : "FAILED",
            (unsigned long long)cpuid_count);

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

static int vmx_test_pci_discovery(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 6: PCI Discovery Guest\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_pci_test_guest(&code, &code_size);

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    int result = vmx_run_guest(vcpu, code, code_size, 50);

    bool passed = (result == VMX_TEST_HALT);
    kprintf("Test 6 %s: PCI discovery guest %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

static int vmx_test_mmio_decode(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 7: MMIO Decode Guest\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_mmio_test_guest(&code, &code_size);

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    /* Override segment limits to 4GB ("big real mode") so the guest can
     * address 0x00A00000 without a #GP.  EPT only maps first 8MB,
     * so the access triggers an EPT violation → MMIO decode.
     * Must set G=1 (bit 15) in access rights: VMX requires bits 31:20
     * of limit to be 0 when G=0.  With G=1, bits 11:0 must be 0xFFF. */
    vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_DS_ACCESS_RIGHTS, 0x8093);  /* G=1, D=0, P=1, DPL=0, S=1, Type=3 */
    vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_ES_ACCESS_RIGHTS, 0x8093);
    vmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_SS_ACCESS_RIGHTS, 0x8093);
    vmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_FS_ACCESS_RIGHTS, 0x8093);
    vmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_GS_ACCESS_RIGHTS, 0x8093);

    int result = vmx_run_guest(vcpu, code, code_size, 50);

    uint32_t stored = device_mmio_test_scratch();
    bool passed = (result == VMX_TEST_HALT) && stored == 0x12345678;
    kprintf("Test 7 %s: MMIO decode guest %s (immediate store 0x%x)\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed", stored);

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/* ===========================================================================
 * Test 8: Interrupt Injection
 * ===========================================================================
 */
static int vmx_test_irq_injection(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 8: Interrupt Injection\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_irq_test_guest(&code, &code_size);

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    int result = vmx_run_guest(vcpu, code, code_size, 30);

    bool passed = (result == VMX_TEST_HALT);
    kprintf("Test 8 %s: Interrupt injection %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/* ===========================================================================
 * Test 9: VirtIO Initialization Dance
 * ===========================================================================
 */
static int vmx_test_virtio_init(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 9: VirtIO Init Dance\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_virtio_init_test_guest(&code, &code_size);

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    int result = vmx_run_guest(vcpu, code, code_size, 50);

    bool passed = (result == VMX_TEST_HALT);
    kprintf("Test 9 %s: VirtIO init %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/* ===========================================================================
 * Test 10: MMIO Decode Guest in 64-bit long mode
 * ===========================================================================
 * Test 7 runs in real mode, where the instruction behind an MMIO exit is
 * fetched without paging. This runs the 64-bit MMIO guest with its own
 * 4-level page tables, so every EPT-violation MMIO exit fetches the
 * faulting instruction through the guest page walk (guest_fetch).
 *
 * The code is copied to 0x7C00 but runs at virtual 0x40007C00 (PDPT[1]
 * aliases the first GiB), so the fetch succeeds only if the walk translates
 * RIP; an identity shortcut would read outside the guest window and fail.
 * Page tables live at 0x10000-0x12FFF, inside the 1 MiB self-test window
 * and below the page allocator's range. EPT maps only 0-8 MiB, so the
 * guest's accesses to 0xA00000 are EPT violations -> MMIO.
 */
#define LM_TEST_PML4        0x10000ULL
#define LM_TEST_PDPT        0x11000ULL
#define LM_TEST_PD          0x12000ULL
#define LM_TEST_CODE_VA     (0x40000000ULL + GUEST_CODE_ADDR)

/* Identity page tables for a 64-bit test guest: PML4 -> PDPT -> PD with
 * 2 MiB pages mapping 0-16 MiB; PDPT[0] maps it at VA 0 and PDPT[1] again
 * at VA 1 GiB. */
static void vmx_lm_page_tables(void)
{
    uint64_t *pml4 = (uint64_t *)(uintptr_t)LM_TEST_PML4;
    uint64_t *pdpt = (uint64_t *)(uintptr_t)LM_TEST_PDPT;
    uint64_t *pd   = (uint64_t *)(uintptr_t)LM_TEST_PD;
    memset(pml4, 0, 3 * 4096);
    pml4[0] = LM_TEST_PDPT | 0x3;                 /* P | RW */
    pdpt[0] = LM_TEST_PD | 0x3;
    pdpt[1] = LM_TEST_PD | 0x3;
    for (uint64_t i = 0; i < 8; i++)
        pd[i] = (i << 21) | 0x83;                 /* P | RW | PS (2 MiB) */
}

/* A 64-bit, paged, CPL 0 guest on the current (initialized) VMCS. */
static void vmx_lm_guest_state(void)
{
    const vmx_caps_t *caps = vmx_get_caps();

    /* Paging on, PAE, EFER.LME|LMA, IA-32e mode guest entry control. */
    uint64_t cr0 = ((CR0_PE | CR0_PG | CR0_NE | CR0_ET) | caps->cr0_fixed0)
                   & caps->cr0_fixed1;
    vmwrite(VMCS_GUEST_CR0, cr0);
    vmwrite(VMCS_CR0_READ_SHADOW, CR0_PE | CR0_PG | CR0_NE | CR0_ET);
    vmwrite(VMCS_GUEST_CR3, LM_TEST_PML4);
    vmwrite(VMCS_GUEST_CR4, (CR4_PAE | caps->cr4_fixed0) & caps->cr4_fixed1);
    vmwrite(VMCS_CR4_READ_SHADOW, CR4_PAE);
    vmwrite(VMCS_GUEST_EFER, EFER_LME | EFER_LMA);

    uint32_t entry_ctls = (uint32_t)vmread(VMCS_ENTRY_CTLS) | VMX_ENTRY_IA32E_MODE;
    entry_ctls = vmx_adjust_controls(entry_ctls, caps->entry_ctls_0,
                                     caps->entry_ctls_1);
    vmwrite(VMCS_ENTRY_CTLS, entry_ctls);

    /* Flat 64-bit segments. The guest never reloads a selector, so no GDT
     * is needed. CS: L=1, D=0. TR must be a busy 64-bit TSS (type 11). */
    vmwrite(VMCS_GUEST_CS_SELECTOR, 0x08);
    vmwrite(VMCS_GUEST_CS_BASE, 0);
    vmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_CS_ACCESS_RIGHTS, 0xA09B);  /* G, L, P, S, type 0xB */
    vmwrite(VMCS_GUEST_SS_SELECTOR, 0x10);
    vmwrite(VMCS_GUEST_SS_BASE, 0);
    vmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_SS_ACCESS_RIGHTS, 0xC093);  /* G, B, P, S, type 3 */
    vmwrite(VMCS_GUEST_DS_SELECTOR, 0x10);
    vmwrite(VMCS_GUEST_DS_BASE, 0);
    vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_DS_ACCESS_RIGHTS, 0xC093);
    vmwrite(VMCS_GUEST_ES_SELECTOR, 0x10);
    vmwrite(VMCS_GUEST_ES_BASE, 0);
    vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_ES_ACCESS_RIGHTS, 0xC093);
    vmwrite(VMCS_GUEST_FS_SELECTOR, 0x10);
    vmwrite(VMCS_GUEST_FS_BASE, 0);
    vmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_FS_ACCESS_RIGHTS, 0xC093);
    vmwrite(VMCS_GUEST_GS_SELECTOR, 0x10);
    vmwrite(VMCS_GUEST_GS_BASE, 0);
    vmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFF);
    vmwrite(VMCS_GUEST_GS_ACCESS_RIGHTS, 0xC093);
    vmwrite(VMCS_GUEST_TR_ACCESS_RIGHTS, 0x8B);    /* P, busy 64-bit TSS */
    vmwrite(VMCS_GUEST_RFLAGS, 0x2);               /* IF=0: no guest IDT */
}

static int vmx_test_mmio_decode_long_mode(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 10: MMIO Decode Guest (64-bit, paged)\n");
    kprintf("========================================\n");

    const uint8_t *code;
    size_t code_size;
    device_get_mmio_test_guest64(&code, &code_size);  /* resets the device */

    vmx_lm_page_tables();

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    vmx_lm_guest_state();

    int result = vmx_run_guest_at(vcpu, code, code_size, LM_TEST_CODE_VA, 50);

    uint32_t stored = device_mmio_test_scratch();
    bool passed = (result == VMX_TEST_HALT) && stored == 0x12345678;
    kprintf("Test 10 %s: 64-bit MMIO decode guest %s (immediate store 0x%x)\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed", stored);

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/* ===========================================================================
 * Test 13: nested VMX
 * ===========================================================================
 * L1 is the small guest hypervisor in boot/common/vmx_nested_guest.asm,
 * copied to 0x20000 and run 64-bit on the page tables above. It checks the
 * VMX instructions' results (VMfailInvalid / VMfailValid with the right
 * error numbers, memory operands), launches a real-mode L2 on its own EPT
 * (EPT12) and handles the exits reflected to it: a VM-entry failure, CPUID,
 * HLT (after which it remaps an EPT12 page and runs INVEPT and INVVPID),
 * an EPT violation it fixes by mapping the page, and a final HLT. Then
 * VMCLEAR, VMXOFF and VMCALL 1. Its layout (0x20000-0x35FFF) is described
 * in the .asm file; everything is inside the 1 MiB self-test window.
 */
extern const uint8_t nvmx_test_l1_start[];
extern const uint8_t nvmx_test_l1_end[];
extern const uint8_t nvmx_pi_send_start[];     /* Test 28's second vCPU */
extern const uint8_t nvmx_pi_send_end[];
#define NVMX_PI_SEND_ADDR       0x40000ULL
static vmx_vcpu_t *vmx_nested_smp_vcpu(void);

#define NVMX_TEST_L1_ADDR       0x20000ULL
#define NVMX_TEST_L1_MAX        0x3000ULL       /* VMXON region follows */
#define NVMX_TEST_RESULT        0x2F000ULL
#define NVMX_TEST_MAGIC         0x5453454EU     /* "NEST" */

static int vmx_test_nested(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 13: Nested VMX (L1 hypervisor runs an L2)\n");
    kprintf("========================================\n");

    const vmx_caps_t *caps = vmx_get_caps();
    if (!caps->ept_supported || !caps->unrestricted_guest) {
        kprintf("Test 13 SKIPPED: nested VMX needs EPT and unrestricted guest\n");
        return 0;
    }

    size_t size = (size_t)(nvmx_test_l1_end - nvmx_test_l1_start);
    if (size > NVMX_TEST_L1_MAX) {
        kprintf("Test 13 FAILED: L1 image is %u bytes\n", (unsigned)size);
        return -1;
    }
    memcpy((void *)(uintptr_t)NVMX_TEST_L1_ADDR, nvmx_test_l1_start, size);
    memset((void *)(uintptr_t)NVMX_TEST_RESULT, 0, 4096);
    vmx_lm_page_tables();

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    nvmx_set_msr_ops(vmx_guest_rdmsr, vmx_guest_wrmsr);
    {
        const uint8_t *unused;      /* resets the MMIO test device (Test 18) */
        size_t unused_size;
        device_get_mmio_test_guest(&unused, &unused_size);
    }
    if (vmx_vmcs_init(vcpu) != 0 || nvmx_enable(vcpu) != 0) {
        kprintf("FAILED: VMCS init / nested VMX enable failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }
    vmx_lm_guest_state();

    bool quiet = g_vmx_quiet;
    g_vmx_quiet = true;
    const volatile uint32_t *res = (const volatile uint32_t *)(uintptr_t)NVMX_TEST_RESULT;
    memset(g_test_irq, 0, sizeof(g_test_irq));
    g_test_ipi_vcpu[1] = vcpu;
    int result = vmx_run_guest_at(vcpu, NULL, 0, NVMX_TEST_L1_ADDR, 1000);
    /* Test 28: L1 stops at step 151; a second vCPU of this L1 posts an
     * interrupt and sends the notification vector to the first, which
     * then goes on after its HLT. */
    int send = 0;
    if (result == VMX_TEST_HALT && res[1] == 151) {
        uint64_t rip = vmread(VMCS_GUEST_RIP) + 1;
        size_t n = (size_t)(nvmx_pi_send_end - nvmx_pi_send_start);
        memcpy((void *)(uintptr_t)NVMX_PI_SEND_ADDR, nvmx_pi_send_start, n);
        vmx_vcpu_t *b = vmx_nested_smp_vcpu();
        send = b ? vmx_run_guest_at(b, NULL, 0, NVMX_PI_SEND_ADDR, 20) : VMX_TEST_ERROR;
        if (b)
            vmx_vcpu_destroy(b);
        vmx_vmptrld(vcpu->vmcs_pa);
        result = vmx_run_guest_at(vcpu, NULL, 0, rip, 1000);
    }
    g_test_ipi_vcpu[1] = NULL;
    memset(g_test_irq, 0, sizeof(g_test_irq));
    g_vmx_quiet = quiet;

    nvmx_stats_t st;
    nvmx_get_stats(vcpu, &st);
    /* Phase 1 (Test 13): RESULT+28 is the exit count when it ended. */
    bool phase1 = res[7] == 5 && res[6] == 1 && st.l2_entries >= 4 &&
                  st.reflected >= 6 && st.ept02_fills >= 4 && st.ept02_flushes >= 2;
    bool done = result == VMX_TEST_HYPERCALL_EXIT && res[0] == NVMX_TEST_MAGIC;
    uint32_t ok2 = res[8], skip2 = res[9];
    bool passed = phase1 && done;

    kprintf("[NVMX] L1 VMX instructions %llu, L2 entries %llu, L2 exits %llu, "
            "reflected %llu, EPT02 fills %llu, EPT02 flushes %llu, INVVPIDs %llu\n",
            (unsigned long long)st.l1_vmx_exits, (unsigned long long)st.l2_entries,
            (unsigned long long)st.l2_exits, (unsigned long long)st.reflected,
            (unsigned long long)st.ept02_fills, (unsigned long long)st.ept02_flushes,
            (unsigned long long)st.invvpid);
    if (phase1)
        kprintf("Test 13 PASSED: nested VMX: L1 ran L2 on EPT12, %u reflected "
                "exits handled, INVEPT/INVVPID emulated\n", res[7]);
    else
        kprintf("Test 13 FAILED: nested VMX: L1 stopped at step %u after %u "
                "L2 exits (result %d)\n", res[1], res[2], result);

    /* Phase 2: one test per feature; skipped when the capability MSRs do
     * not offer it to L1. */
    static const struct { uint32_t bit; const char *what; } t2[] = {
        { 1, "nested VMX MSR areas: VM-entry MSR-load failure at entry 2, "
             "exit MSR store and load" },
        { 2, "nested VMX-preemption timer: L2 stopped by L1's timer, saved value 0" },
        { 4, "nested EPT accessed/dirty flags set in L1's EPT12" },
        { 8, "nested EPT execute-only page: L2 ran it, a read was an EPT violation" },
        { 16, "nested MMIO: L2 reached L0's MMIO test device through L1's EPT12" },
        { 32, "nested EPT misconfiguration in L1's EPT12 reflected to L1" },
        { 64, "VMX instructions in L2 (VMXON, VMREAD) exit to L1 with their "
              "qualification and instruction information" },
        { 128, "nested VMCS shadowing: L2's VMREAD/VMWRITE on L1's shadow VMCS, "
               "bitmap exit to L1, VMLAUNCH of a shadow VMCS fails" },
        { 256, "nested TPR shadow and APIC-access virtualization: L2's TPR write "
               "in L1's virtual-APIC page, TPR-below-threshold and APIC-access exits" },
        /* Tests 24-28 (Test 23 is the two-vCPU test below) */
        { 512, "nested APIC-register virtualization: L2 reads L1's virtual-APIC "
               "page without an exit, a write is an APIC-write exit to L1" },
        { 1024, "nested virtual-interrupt delivery: RVI delivered to L2 once it sets "
                "IF, its EOI virtualized, EOI-induced exit to L1" },
        { 2048, "nested x2APIC virtualization: L2's TPR/ID RDMSR, TPR WRMSR, "
                "self-IPI and EOI on L1's virtual-APIC page" },
        { 4096, "nested posted interrupts: L1's notification vector while L2 "
                "runs delivers the descriptor's vector to L2" },
        { 8192, "nested posted interrupts from another vCPU of L1" },
    };
    for (unsigned i = 0; i < sizeof(t2) / sizeof(t2[0]); i++) {
        unsigned num = i < 9 ? 14 + i : 15 + i;
        if (skip2 & t2[i].bit) {
            kprintf("Test %u SKIPPED: %s (not offered: L0's processor lacks it)\n",
                    num, t2[i].what);
        } else if ((ok2 & t2[i].bit) &&
                   (t2[i].bit != 16 || device_mmio_test_scratch() == 0x12345678) &&
                   (t2[i].bit != 8192 || send == VMX_TEST_HYPERCALL_EXIT)) {
            kprintf("Test %u PASSED: %s\n", num, t2[i].what);
        } else {
            kprintf("Test %u FAILED: %s (L1 stopped at step %u; last L2 exit "
                    "%u, qualification 0x%x, L2 RIP 0x%x)\n",
                    num, t2[i].what, res[1], res[11], res[12], res[13]);
            passed = false;
        }
    }
    kprintf("[NVMX] posted-interrupt notifications %llu, x2APIC MSRs virtualized %llu\n",
            (unsigned long long)st.posted, (unsigned long long)st.x2apic);

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

/* VMX Test 23: two vCPUs of one L1 VM (one EPT01, shared L1 memory) and
 * one VMCS12. The L1 code (vmx_nested_guest.asm, nvmx_smp_start) runs on
 * vCPU A and vCPU B in turn, each up to a HLT: B's VMPTRLD of the VMCS A
 * has current sees A's VMWRITE, A's VMREAD sees B's, B's VMCLEAR leaves B
 * without a current VMCS. The booted hypervisor runs one physical CPU, so
 * the vCPUs take turns. */
extern const uint8_t nvmx_smp_start[];
extern const uint8_t nvmx_smp_end[];
extern const uint8_t nvmx_smp_b[];             /* vCPU B's entry */

#define NVMX_SMP_BASE   0x48000ULL
#define NVMX_SMP_DATA   0x4D000ULL

static vmx_vcpu_t *vmx_nested_smp_vcpu(void)
{
    vmx_vcpu_t *v = vmx_vcpu_create();
    if (!v)
        return NULL;
    if (vmx_vmcs_init(v) != 0 || nvmx_enable(v) != 0) {
        vmx_vcpu_destroy(v);
        return NULL;
    }
    vmx_lm_guest_state();
    return v;
}

/* Resume @v after the HLT it stopped at. */
static int vmx_nested_smp_resume(vmx_vcpu_t *v)
{
    vmx_vmptrld(v->vmcs_pa);
    return vmx_run_guest_at(v, NULL, 0, vmread(VMCS_GUEST_RIP) + 1, 50);
}

static int vmx_test_nested_smp(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 23: Nested VMX, two vCPUs of one L1\n");
    kprintf("========================================\n");

    const vmx_caps_t *caps = vmx_get_caps();
    if (!caps->ept_supported || !caps->unrestricted_guest) {
        kprintf("Test 23 SKIPPED: nested VMX needs EPT and unrestricted guest\n");
        return 0;
    }
    size_t size = (size_t)(nvmx_smp_end - nvmx_smp_start);
    memset((void *)(uintptr_t)NVMX_SMP_BASE, 0, 0x6000);
    memcpy((void *)(uintptr_t)NVMX_SMP_BASE, nvmx_smp_start, size);
    vmx_lm_page_tables();

    vmx_vcpu_t *a = vmx_nested_smp_vcpu();
    vmx_vcpu_t *b = a ? vmx_nested_smp_vcpu() : NULL;
    if (!a || !b) {
        kprintf("Test 23 FAILED: vCPU / nested VMX setup failed\n");
        if (a)
            vmx_vcpu_destroy(a);
        return -1;
    }

    const volatile uint32_t *d32 = (const volatile uint32_t *)(uintptr_t)NVMX_SMP_DATA;
    const volatile uint64_t *d64 = (const volatile uint64_t *)(uintptr_t)NVMX_SMP_DATA;
    bool quiet = g_vmx_quiet;
    g_vmx_quiet = true;
    int r1 = vmx_run_guest_at(a, NULL, 0, NVMX_SMP_BASE, 50);
    int r2 = d32[11] ? VMX_TEST_ERROR :
             vmx_run_guest_at(b, NULL, 0, NVMX_SMP_BASE +
                              (uint64_t)(nvmx_smp_b - nvmx_smp_start), 50);
    int r3 = d32[11] ? VMX_TEST_ERROR : vmx_nested_smp_resume(a);
    int r4 = d32[11] ? VMX_TEST_ERROR : vmx_nested_smp_resume(b);
    g_vmx_quiet = quiet;

    nvmx_stats_t sb;
    nvmx_get_stats(b, &sb);
    bool passed = r1 == VMX_TEST_HALT && r2 == VMX_TEST_HALT &&
                  r3 == VMX_TEST_HYPERCALL_EXIT && r4 == VMX_TEST_HYPERCALL_EXIT &&
                  d32[11] == 0 && d64[5] == 0x1111 && d64[6] == 0x2222 &&
                  sb.v12_shared >= 1;
    if (passed)
        kprintf("Test 23 PASSED: nested VMX on two vCPUs of one L1: a VMCS12 "
                "current on both shares its state, VMCLEAR on one clears it\n");
    else
        kprintf("Test 23 FAILED: nested VMX on two vCPUs (results %d %d %d %d, "
                "failed step %u, B read 0x%llx, A read 0x%llx, shared %llu)\n",
                r1, r2, r3, r4, d32[11], (unsigned long long)d64[5],
                (unsigned long long)d64[6], (unsigned long long)sb.v12_shared);
    vmx_vcpu_destroy(b);
    vmx_vcpu_destroy(a);
    return passed ? 0 : -1;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int init_vmx_subsystem(void)
{
    kprintf("\n=== Initializing Intel VMX ===\n");

    int ret = vmx_init();
    if (ret != 0) {
        kprintf("[VMX] Initialization failed (ret=%d)\n", ret);
        return ret;
    }

    /* Set up EPT identity map for test guests */
    ret = setup_ept_identity_map();
    if (ret != 0) {
        kprintf("[VMX] EPT setup failed\n");
        return ret;
    }

    kprintf("[VMX] VMX root operation active\n");
    return 0;
}

/* ===========================================================================
 * Guest MSR / XSETBV policy tests
 * ===========================================================================
 */

/* Real-mode guest: IVT[13] (#GP) -> pass handler, then WRMSR of
 * IA32_PERF_GLOBAL_CTRL (0x38F, not in the guest MSR allow-list; value 0
 * is harmless even if it reached hardware). #GP -> VMCALL 1 (pass); no
 * fault -> HLT (fail).
 *   0x7C00  mov word [0x34], 0x7C1C ; mov word [0x36], 0
 *   0x7C0C  mov ecx, 0x38F ; xor eax, eax ; xor edx, edx
 *   0x7C18  wrmsr
 *   0x7C1A  cli ; hlt
 *   0x7C1C  mov eax, 1 ; vmcall ; hlt
 */
static const uint8_t guest_code_msr_unlisted_wrmsr[] = {
    0xC7, 0x06, 0x34, 0x00, 0x1C, 0x7C,
    0xC7, 0x06, 0x36, 0x00, 0x00, 0x00,
    0x66, 0xB9, 0x8F, 0x03, 0x00, 0x00,
    0x66, 0x31, 0xC0,
    0x66, 0x31, 0xD2,
    0x0F, 0x30,
    0xFA, 0xF4,
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,
    0x0F, 0x01, 0xC1,
    0xF4,
};

/* Real-mode guest: IA32_DEBUGCTL (0x1D9). BTF (2) is accepted and reads
 * back; LBR (1) is accepted and dropped (reads back 0); BTS (0x80) and
 * reserved bit 3 raise #GP and leave the MSR unchanged. VMCALL 1 = pass,
 * HLT = fail. IVT[13] (#GP) points at the fail stub except around the
 * two writes that must fault (the handlers drop the IRET frame).
 *   0x7C00  mov word [0x34], fail ; mov word [0x36], 0
 *   0x7C0C  mov ecx, 0x1D9 ; xor edx, edx ; mov eax, 2 ; wrmsr
 *   0x7C1D  xor eax, eax ; rdmsr ; cmp eax, 2 ; jne fail
 *   0x7C28  mov eax, 1 ; wrmsr ; rdmsr ; test eax, eax ; jnz fail
 *   0x7C37  mov word [0x34], gp1 ; mov eax, 0x80 ; wrmsr ; jmp fail
 *   0x7C47  gp1: add sp, 6 ; mov word [0x34], gp2 ; mov eax, 8 ; wrmsr ;
 *           jmp fail
 *   0x7C5A  gp2: add sp, 6 ; mov word [0x34], fail ; rdmsr ;
 *           test eax, eax ; jnz fail ; mov eax, 1 ; vmcall ; hlt
 *   0x7C74  fail: cli ; hlt
 */
static const uint8_t guest_code_debugctl[] = {
    0xC7, 0x06, 0x34, 0x00, 0x74, 0x7C, 0xC7, 0x06, 0x36, 0x00, 0x00, 0x00,
    0x66, 0xB9, 0xD9, 0x01, 0x00, 0x00, 0x66, 0x31, 0xD2, 0x66, 0xB8, 0x02,
    0x00, 0x00, 0x00, 0x0F, 0x30, 0x66, 0x31, 0xC0, 0x0F, 0x32, 0x66, 0x83,
    0xF8, 0x02, 0x75, 0x4C, 0x66, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0x30,
    0x0F, 0x32, 0x66, 0x85, 0xC0, 0x75, 0x3D, 0xC7, 0x06, 0x34, 0x00, 0x47,
    0x7C, 0x66, 0xB8, 0x80, 0x00, 0x00, 0x00, 0x0F, 0x30, 0xEB, 0x2D, 0x83,
    0xC4, 0x06, 0xC7, 0x06, 0x34, 0x00, 0x5A, 0x7C, 0x66, 0xB8, 0x08, 0x00,
    0x00, 0x00, 0x0F, 0x30, 0xEB, 0x1A, 0x83, 0xC4, 0x06, 0xC7, 0x06, 0x34,
    0x00, 0x74, 0x7C, 0x0F, 0x32, 0x66, 0x85, 0xC0, 0x75, 0x0A, 0x66, 0xB8,
    0x01, 0x00, 0x00, 0x00, 0x0F, 0x01, 0xC1, 0xF4, 0xFA, 0xF4,
};

/* Real-mode guest: CR4.OSXSAVE=1, XSETBV XCR0=3 (valid, must complete),
 * then XSETBV XCR0=4 (AVX state without x87: invalid, must #GP).
 * IVT[13] points at a fail stub until the valid XSETBV is done.
 *   0x7C00  mov word [0x34], 0x7C42 ; mov word [0x36], 0   (#GP -> fail)
 *   0x7C0C  mov eax, cr4 ; or eax, 0x40000 ; mov cr4, eax
 *   0x7C18  xor ecx, ecx ; xor edx, edx ; mov eax, 3
 *   0x7C24  xsetbv
 *   0x7C27  mov word [0x34], 0x7C38                    (#GP -> pass)
 *   0x7C2D  mov eax, 4
 *   0x7C33  xsetbv
 *   0x7C36  cli ; hlt                                  (accepted: fail)
 *   0x7C38  mov eax, 1 ; vmcall ; hlt                  (pass)
 *   0x7C42  cli ; hlt                                  (fail)
 */
static const uint8_t guest_code_xsetbv_invalid[] = {
    0xC7, 0x06, 0x34, 0x00, 0x42, 0x7C,
    0xC7, 0x06, 0x36, 0x00, 0x00, 0x00,
    0x0F, 0x20, 0xE0,
    0x66, 0x0D, 0x00, 0x00, 0x04, 0x00,
    0x0F, 0x22, 0xE0,
    0x66, 0x31, 0xC9,
    0x66, 0x31, 0xD2,
    0x66, 0xB8, 0x03, 0x00, 0x00, 0x00,
    0x0F, 0x01, 0xD1,
    0xC7, 0x06, 0x34, 0x00, 0x38, 0x7C,
    0x66, 0xB8, 0x04, 0x00, 0x00, 0x00,
    0x0F, 0x01, 0xD1,
    0xFA, 0xF4,
    0x66, 0xB8, 0x01, 0x00, 0x00, 0x00,
    0x0F, 0x01, 0xC1,
    0xF4,
    0xFA, 0xF4,
};

static int vmx_test_msr_unlisted_wrmsr(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 11: WRMSR to unlisted MSR -> #GP\n");
    kprintf("========================================\n");

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    int result = vmx_run_guest(vcpu, guest_code_msr_unlisted_wrmsr,
                               sizeof(guest_code_msr_unlisted_wrmsr), 10);

    bool passed = (result == VMX_TEST_HYPERCALL_EXIT);
    kprintf("Test 11 %s: VMX unlisted-MSR WRMSR %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "raised #GP" : "did not raise #GP");

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

static int vmx_test_xsetbv_invalid(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 12: XSETBV invalid XCR0 -> #GP\n");
    kprintf("========================================\n");

    if (!gcp_host_caps()->xsave) {
        kprintf("Test 12 SKIPPED: CPU has no XSAVE\n");
        return 0;
    }

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    int result = vmx_run_guest(vcpu, guest_code_xsetbv_invalid,
                               sizeof(guest_code_xsetbv_invalid), 20);

    bool passed = (result == VMX_TEST_HYPERCALL_EXIT) && vcpu->xcr0 == 3;
    kprintf("Test 12 %s: VMX XSETBV XCR0=3 %s, XCR0=4 %s\n",
            passed ? "PASSED" : "FAILED",
            vcpu->xcr0 == 3 ? "accepted" : "not accepted",
            result == VMX_TEST_HYPERCALL_EXIT ? "raised #GP"
                                              : "did not raise #GP");

    vmx_vcpu_destroy(vcpu);
    /* Back to the host's XCR0 for later guests */
    gcp_guest_xcr0_load(GCP_XFEATURE_FP);
    return passed ? 0 : -1;
}

static int vmx_test_debugctl(void)
{
    kprintf("\n========================================\n");
    kprintf(" VMX Test 29: IA32_DEBUGCTL write checks\n");
    kprintf("========================================\n");

    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("FAILED: Could not create vCPU\n");
        return -1;
    }
    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("FAILED: VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    int result = vmx_run_guest(vcpu, guest_code_debugctl,
                               sizeof(guest_code_debugctl), 20);

    bool passed = (result == VMX_TEST_HYPERCALL_EXIT);
    kprintf("Test 29 %s: VMX IA32_DEBUGCTL: BTF kept, LBR dropped, "
            "BTS and a reserved bit raised #GP%s\n",
            passed ? "PASSED" : "FAILED", passed ? "" : " (not as expected)");

    vmx_vcpu_destroy(vcpu);
    return passed ? 0 : -1;
}

int vmx_run_guest_tests(void)
{
    int failures = 0;

    kprintf("\n");
    kprintf("==============================================================\n");
    kprintf("           QuantaVirt VMX Guest Execution Tests\n");
    kprintf("==============================================================\n");

    if (!vmx_is_enabled()) {
        kprintf("ERROR: VMX is not enabled! Run vmx_init() first.\n");
        return -1;
    }

    /* Reset statistics */
    memset(&g_vmx_stats, 0, sizeof(g_vmx_stats));

    /* The built-in test guests are trusted real-mode programs that run on the
     * EPT identity map (GPA == HPA) and place their virtqueues below 1MB.
     * Publish an explicit identity window just for them; the device backends
     * fail closed outside of it. */
    guest_mem_window_set(0, SELFTEST_GUEST_WINDOW_SIZE);

    /* Run individual tests */
    if (vmx_test_hlt() != 0) failures++;
    if (vmx_test_cpuid() != 0) failures++;
    if (vmx_test_vmcall() != 0) failures++;
    if (vmx_test_io() != 0) failures++;
    if (vmx_test_loop() != 0) failures++;
    if (vmx_bench_exit_latency() != 0) failures++;
    if (vmx_bench_exit_paths() != 0) failures++;
    if (vmx_test_pci_discovery() != 0) failures++;
    if (vmx_test_mmio_decode() != 0) failures++;
    if (vmx_test_irq_injection() != 0) failures++;
    if (vmx_test_virtio_init() != 0) failures++;
    if (vmx_test_mmio_decode_long_mode() != 0) failures++;
    if (vmx_test_msr_unlisted_wrmsr() != 0) failures++;
    if (vmx_test_xsetbv_invalid() != 0) failures++;
    if (vmx_test_debugctl() != 0) failures++;
    if (vmx_test_nested() != 0) failures++;
    if (vmx_test_nested_smp() != 0) failures++;

    guest_mem_window_release(0);

    /* Summary */
    kprintf("\n");
    kprintf("==============================================================\n");
    if (failures == 0) {
        kprintf("          All VMX Guest Tests PASSED!\n");
    } else {
        kprintf("          %d VMX Guest Test(s) FAILED\n", failures);
    }
    kprintf("==============================================================\n");
    kprintf("\n");

    return failures;
}

/* ===========================================================================
 * VMX Linux Guest Boot Support
 * ===========================================================================
 * Boots a real Linux kernel using EPT identity mapping over the full guest
 * memory. Uses the same inline-asm VMLAUNCH/VMRESUME loop as tests but
 * with a Linux-aware exit handler.
 * ===========================================================================
 */

/* Guest device interfaces */
extern void guest_pit_check_timer(void);
extern uint16_t guest_pit_get_reload(void);
extern uint8_t guest_pic_get_master_imr(void);
extern uint8_t guest_pic_get_master_irr(void);
extern uint8_t guest_pic_get_master_isr(void);
extern uint8_t guest_pic_get_master_offset(void);
extern int guest_lapic_irq_check(void);
extern void guest_lapic_irq_ack(int vector);
extern void guest_lapic_timer_set_ratio(uint32_t tsc_num, uint32_t tsc_den);
extern bool guest_pic_has_irq(void);
extern int  guest_pic_get_vector(void);
extern uint64_t guest_acpi_build(uint8_t *guest_mem, int num_cpus);
extern const char *guest_uart_get_capture(int *len);

/**
 * Set up EPT for Linux guest.
 * Maps GPA 0 -> HPA guest_mem_base (not identity map!).
 * Also maps LAPIC/IOAPIC MMIO regions at their physical addresses.
 * Uses 2MB pages for efficiency.
 */
static uint64_t setup_ept_for_linux(uint64_t guest_mem_base,
                                      uint64_t guest_mem_size)
{
    const vmx_caps_t *caps = vmx_get_caps();
    uint64_t num_4k_pages = guest_mem_size / 4096;

    /* Check if guest_mem_base is 2MB-aligned; if so, use 2MB pages */
    bool use_2mb = ((guest_mem_base & 0x1FFFFF) == 0);

    /* Allocate PML4 */
    uint64_t *pml4 = (uint64_t *)page_alloc_zero();
    if (!pml4) return 0;

    /* Allocate PDPT for first 512GB */
    uint64_t *pdpt0 = (uint64_t *)page_alloc_zero();
    if (!pdpt0) return 0;
    pml4[0] = virt_to_phys(pdpt0) | 0x7;

    if (use_2mb) {
        /* 2MB pages — guest_mem_base is 2MB aligned */
        int num_2mb_pages = (guest_mem_size + (2ULL << 20) - 1) / (2ULL << 20);
        int num_pds = (num_2mb_pages + 511) / 512;
        for (int di = 0; di < num_pds; di++) {
            uint64_t *pd = (uint64_t *)page_alloc_zero();
            if (!pd) return 0;
            pdpt0[di] = virt_to_phys(pd) | 0x7;

            int entries = num_2mb_pages - (di * 512);
            if (entries > 512) entries = 512;
            for (int ei = 0; ei < entries; ei++) {
                uint64_t gpa_2mb = (uint64_t)(di * 512 + ei) << 21;
                uint64_t hpa_2mb = guest_mem_base + gpa_2mb;
                pd[ei] = hpa_2mb | (1ULL << 7) | (6ULL << 3) | 0x7;
            }
        }
        kprintf("[EPT] Using 2MB pages (%d entries)\n", num_2mb_pages);
    } else {
        /* 4KB pages — guest_mem_base is NOT 2MB aligned */
        /* We need: PML4 -> PDPT -> PD -> PT (4 levels) */
        int num_pts = (num_4k_pages + 511) / 512;   /* PTs needed */
        int num_pds = (num_pts + 511) / 512;         /* PDs needed */

        for (int di = 0; di < num_pds; di++) {
            uint64_t *pd = (uint64_t *)page_alloc_zero();
            if (!pd) return 0;
            pdpt0[di] = virt_to_phys(pd) | 0x7;

            int pts_in_pd = num_pts - (di * 512);
            if (pts_in_pd > 512) pts_in_pd = 512;

            for (int ti = 0; ti < pts_in_pd; ti++) {
                uint64_t *pt = (uint64_t *)page_alloc_zero();
                if (!pt) return 0;
                pd[ti] = virt_to_phys(pt) | 0x7;

                int pages_in_pt = (int)(num_4k_pages -
                    (uint64_t)(di * 512 + ti) * 512);
                if (pages_in_pt > 512) pages_in_pt = 512;
                if (pages_in_pt < 0) pages_in_pt = 0;

                for (int pi = 0; pi < pages_in_pt; pi++) {
                    uint64_t gpa_4k = ((uint64_t)(di * 512 + ti) * 512 +
                                       pi) * 4096;
                    uint64_t hpa_4k = guest_mem_base + gpa_4k;
                    /* 4KB page: HPA | MemType WB(bits 5:3=6) | RWX(bits 2:0=7) */
                    pt[pi] = hpa_4k | (6ULL << 3) | 0x7;
                }
            }
        }
        kprintf("[EPT] Using 4KB pages (%llu entries, base not 2MB aligned)\n",
                (unsigned long long)num_4k_pages);
    }

    /* Map LAPIC (0xFEE00000) and IOAPIC (0xFEC00000) — identity mapped, UC */
    /* These are at GPA 3GB+: PDPT index 3 */
    uint64_t *pdpt3_pd = (uint64_t *)page_alloc_zero();
    if (pdpt3_pd) {
        pdpt0[3] = virt_to_phys(pdpt3_pd) | 0x7;
        /* LAPIC (0xFEE00000) and IOAPIC (0xFEC00000) are NOT mapped in EPT.
         * Accesses cause EPT violations, which are handled as MMIO via
         * the EPT violation handler -> mmio_read/mmio_write dispatch.
         * Entries pdpt3_pd[502] and pdpt3_pd[503] are left as 0 (unmapped). */
    }

    uint64_t eptp = virt_to_phys(pml4) | VMX_EPTP_PAGE_WALK_4 | VMX_EPTP_MEM_TYPE_WB;
    if (caps->ept_ad_bits)
        eptp |= VMX_EPTP_AD_ENABLE;

    kprintf("[EPT] Linux map: GPA 0-%lluMB -> HPA 0x%llx + APIC, EPTP=0x%llx\n",
            (unsigned long long)(guest_mem_size >> 20),
            (unsigned long long)guest_mem_base,
            (unsigned long long)eptp);
    return eptp;
}

/* nvmx_l1_interrupt()'s @take: acknowledge L1's next interrupt. */
static int vmx_linux_take_irq(void *ctx)
{
    (void)ctx;
    int v = guest_lapic_irq_check();
    if (v >= 0) {
        guest_lapic_irq_ack(v);
        return v;
    }
    return guest_pic_has_irq() ? guest_pic_get_vector() : -1;
}

/* CPUID leaf 15H as the Linux guest sees it: the host's, or a 25 MHz
 * crystal and a 2 GHz TSC when the host gives no ratio. The guest's LAPIC
 * timer runs at that crystal clock (Linux takes its APIC timer period from
 * this leaf). */
static void vmx_linux_cpuid15(cpuid_regs_t *regs)
{
    if (regs->ebx == 0 || regs->eax == 0) {
        regs->eax = 1;          /* denominator */
        regs->ebx = 80;         /* numerator */
        regs->ecx = 25000000;   /* 25 MHz crystal: TSC = 25 MHz * 80 / 1 */
    }
}

/**
 * Handle VMX exit for Linux guest.
 * Returns: 0 = continue, 1 = halt, -1 = error
 */
static int vmx_linux_handle_exit(vmx_vcpu_t *vcpu)
{
    uint32_t reason = vcpu->last_exit_reason & 0xFFFF;

    /* Nested VMX: an exit while L2 runs is reflected to L1 or handled
     * there; what is left is handled below on VMCS02. */
    if (nvmx_in_l2(vcpu)) {
        int r = nvmx_handle_l2_exit(vcpu);
        if (r == NVMX_RES_CONTINUE)
            return 0;
        if (r == NVMX_RES_ERROR)
            return -1;
        if (r == NVMX_RES_MMIO)
            return vmx_handle_l2_mmio(vcpu);
        if (reason == VMX_EXIT_HLT) {
            /* L2's HLT, not intercepted by L1: L1's interrupts reach it
             * from the run loop (nvmx_l1_interrupt) */
            vmx_skip_instruction();
            return 0;
        }
    }

    switch (reason) {
    case VMX_EXIT_HLT: {
        /* HLT = wait for interrupt in Linux */
        static uint64_t hlt_count = 0;
        hlt_count++;
        if (hlt_count == 1 || hlt_count == 10 || hlt_count == 100) {
            kprintf("[LINUX] HLT #%llu RIP=0x%llx IF=%d "
                    "PIT_reload=%u PIC_imr=0x%02x irr=0x%02x isr=0x%02x off=0x%02x\n",
                    (unsigned long long)hlt_count,
                    (unsigned long long)vmread(VMCS_GUEST_RIP),
                    !!(vmread(VMCS_GUEST_RFLAGS) & (1ULL << 9)),
                    guest_pit_get_reload(),
                    guest_pic_get_master_imr(),
                    guest_pic_get_master_irr(),
                    guest_pic_get_master_isr(),
                    guest_pic_get_master_offset());
        }
        vmx_skip_instruction();
        /* Clear any blocking state (STI, MOV-SS) — HLT consumes it */
        vmwrite(VMCS_GUEST_INTERRUPTIBILITY, 0);
        guest_pit_check_timer();
        /* Check LAPIC timer */
        {
            int lapic_vec = guest_lapic_irq_check();
            if (lapic_vec >= 0) {
                uint64_t rflags = vmread(VMCS_GUEST_RFLAGS);
                if (rflags & (1ULL << 9)) {
                    vmwrite(VMCS_ENTRY_INTR_INFO,
                            VMX_INTR_INFO_INTERRUPT((uint8_t)lapic_vec));
                    guest_lapic_irq_ack(lapic_vec);
                    return 0;
                }
                /* IF=0: it stays pending for the run loop */
            }
        }
        if (guest_pic_has_irq()) {
            uint64_t rflags = vmread(VMCS_GUEST_RFLAGS);
            if (rflags & (1ULL << 9)) { /* IF set */
                int vec = guest_pic_get_vector();
                if (vec >= 0) {
                    vmwrite(VMCS_ENTRY_INTR_INFO,
                            VMX_INTR_INFO_INTERRUPT((uint8_t)vec));
                }
            }
        }
        return 0;
    }

    case VMX_EXIT_CPUID: {
        uint32_t leaf = (uint32_t)vcpu->rax;
        uint32_t subleaf = (uint32_t)vcpu->rcx;
        cpuid_regs_t regs;
        cpuid(leaf, subleaf, &regs);

        /* Mask features based on what our VMX config actually supports */
        if (leaf == 1) {
            /* Mask hypervisor bit for transparent operation */
            regs.ecx &= ~(1U << 31);
            /* Mask x2APIC — force xAPIC (MMIO) mode since we emulate LAPIC via MMIO */
            regs.ecx &= ~(1U << 21);
            /* Mask TSC-Deadline — force periodic LAPIC timer mode */
            regs.ecx &= ~(1U << 24);
            /* PDCM: IA32_PERF_CAPABILITIES (345H), like the rest of the
             * PMU, is not virtualized; Linux reads it with rdmsr */
            regs.ecx &= ~(1U << 15);
            /* SMX is not offered (the guest may not set CR4.SMXE); VMX
             * only with nested VMX (nested_vmx=1) */
            regs.ecx &= ~((1U << 5) | (1U << 6));
            if (nvmx_cpuid_vmx(vcpu))
                regs.ecx |= 1U << 5;
        }

        /* Check which secondary controls are active */
        uint32_t proc2 = (uint32_t)vmread(VMCS_PROC_BASED_CTLS2);

        if (leaf == 7 && subleaf == 0) {
            /* Mask INVPCID if not enabled in secondary controls */
            if (!(proc2 & VMX_PROC2_INVPCID))
                regs.ebx &= ~(1U << 10);
            /* Mask WAITPKG (TPAUSE/UMONITOR/UMWAIT) — not virtualized */
            regs.ecx &= ~(1U << 5);
            /* MPX (IA32_BNDCFGS) and Intel PT (the RTIT MSRs): not
             * virtualized, their MSRs #GP */
            regs.ebx &= ~((1U << 14) | (1U << 25));
            /* AMX (BF16, TILE, INT8): its tile state needs XFD
             * (IA32_XFD/XFD_ERR), which is not virtualized. Linux, told
             * of AMX without XFD, sets XTILECFG without XTILEDATA in
             * XCR0, which XSETBV refuses. */
            regs.edx &= ~((1U << 22) | (1U << 24) | (1U << 25));
            /* Features whose MSRs or state are not virtualized (their MSRs
             * are not in the guest MSR allow-list and would #GP): CET
             * shadow stack / IBT, IBRS/IBPB, STIBP, L1D_FLUSH,
             * ARCH_CAPABILITIES, CORE_CAPABILITIES, SSBD. */
            regs.ecx &= ~(1U << 7);
            regs.edx &= ~((1U << 20) | (1U << 26) | (1U << 27) | (1U << 28) |
                          (1U << 29) | (1U << 30) | (1U << 31));
        }

        if (leaf == 0x80000001) {
            /* Mask RDTSCP if not enabled in secondary controls */
            if (!(proc2 & VMX_PROC2_RDTSCP))
                regs.edx &= ~(1U << 27);
        }

        if (leaf == 0x80000008) {
            /* AMD-style speculation controls: not virtualized */
            regs.ebx &= ~((1U << 12) | (1U << 14) | (1U << 15) |
                          (1U << 24) | (1U << 25));
        }

        if (leaf == 7 && subleaf == 1) {
            /* AMX-FP16 and AMX-COMPLEX (AMX is hidden) */
            regs.eax &= ~(1U << 21);
            regs.edx &= ~(1U << 8);
        }

        /* Intel PT (leaf 14H) and AMX tile and TMUL information (1DH,
         * 1EH): hidden in leaf 7 */
        if (leaf == 0x14 || leaf == 0x1D || leaf == 0x1E)
            regs.eax = regs.ebx = regs.ecx = regs.edx = 0;

        if (leaf == 0xD && subleaf == 0) {
            /* The sizes for the guest's XCR0 (EBX) and for all it is
             * offered (ECX), not for the XCR0 loaded now */
            regs.eax &= ~(uint32_t)VMX_GUEST_XCR0_HIDDEN;
            regs.ebx = gcp_xsave_size(vcpu->xcr0 ? vcpu->xcr0 : GCP_XFEATURE_FP,
                                      false);
            regs.ecx = gcp_xsave_size(regs.eax | ((uint64_t)regs.edx << 32),
                                      false);
        }
        if (leaf == 0xD && (subleaf == 3 || subleaf == 4 ||
                            subleaf == 17 || subleaf == 18))
            regs.eax = regs.ebx = regs.ecx = regs.edx = 0;

        if (leaf == 0xD && subleaf == 1) {
            /* XSAVES/XRSTORS need IA32_XSS, and XFD needs IA32_XFD and
             * IA32_XFD_ERR, neither of which is virtualized. Without XFD
             * Linux does not enable AMX's dynamic state. */
            regs.eax &= ~((1U << 3) | (1U << 4));
            /* Compacted (XSAVEC) size for the guest's XCR0; IA32_XSS is
             * not offered, so it holds no supervisor state */
            regs.ebx = gcp_xsave_size(vcpu->xcr0 ? vcpu->xcr0 : GCP_XFEATURE_FP,
                                      true);
        }

        if (leaf == 0x15) {
            /* TSC / core crystal clock: Linux then skips PIT-based TSC and
             * APIC timer calibration (TSC = ECX * EBX / EAX). */
            vmx_linux_cpuid15(&regs);
        }

        if (leaf == 0x16) {
            /*
             * CPUID leaf 0x16: Processor Frequency Information
             * If host doesn't provide, synthesize 2GHz.
             */
            if (regs.eax == 0) {
                regs.eax = 2000;    /* base freq MHz */
                regs.ebx = 2000;    /* max freq MHz */
                regs.ecx = 100;     /* bus freq MHz */
            }
        }

        vcpu->rax = regs.eax;
        vcpu->rbx = regs.ebx;
        vcpu->rcx = regs.ecx;
        vcpu->rdx = regs.edx;
        vmx_skip_instruction();
        return 0;
    }

    case VMX_EXIT_VMCALL:
        /* In VMX operation VMCALL is L1's VMX instruction (VMfail). */
        if (nvmx_handle_l1_exit(vcpu, reason) == NVMX_RES_CONTINUE)
            return 0;
        kprintf("[LINUX] VMCALL at RIP=0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_RIP));
        vmx_skip_instruction();
        return 0;

    case VMX_EXIT_IO_INSTR: {
        uint64_t qual = vcpu->last_exit_qual;
        uint16_t port = (uint16_t)((qual >> 16) & 0xFFFF);
        uint8_t size = (uint8_t)((qual & 0x7) + 1);
        bool is_out = !(qual & (1ULL << 3));

        if (is_out) {
            uint64_t mask = (size < 4) ? ((1ULL << (size * 8)) - 1) : 0xFFFFFFFF;
            uint32_t value = (uint32_t)(vcpu->rax & mask);
            pio_write(NULL, port, value, size);
        } else {
            uint32_t value = pio_read(NULL, port, size);
            uint64_t mask = (size < 4) ? ((1ULL << (size * 8)) - 1) : 0xFFFFFFFF;
            vcpu->rax = (vcpu->rax & ~mask) | (value & mask);
        }
        vmx_skip_instruction();
        return 0;
    }

    case VMX_EXIT_CR_ACCESS:
        /* Full MOV CR/CLTS/LMSW emulation with value checks and the VMX
         * fixed bits (vmx_emulate_cr_access). */
        return vmx_emulate_cr_access(vcpu);

    case VMX_EXIT_RDMSR:
    case VMX_EXIT_WRMSR:
        /* Allow-list in vmx_guest_rdmsr/wrmsr; anything else gets #GP. */
        vmx_emulate_msr(vcpu, reason == VMX_EXIT_WRMSR);
        return 0;

    case 0: { /* Exception or NMI */
        uint64_t intr_info = vmread(VMCS_EXIT_INTR_INFO);
        uint32_t vector = intr_info & VMX_INTR_INFO_VECTOR_MASK;
        bool has_ec = (intr_info & VMX_INTR_INFO_ERROR_CODE_VALID) != 0;
        uint32_t ec = has_ec ? (uint32_t)vmread(VMCS_EXIT_INTR_ERROR_CODE) : 0;

        if (vector == 2) {
            /* NMI — just continue */
            return 0;
        }

        /* Log exceptions for debugging */
        {
            static int exc_log_count = 0;
            if (exc_log_count < 30) {
                uint64_t rip = vmread(VMCS_GUEST_RIP);
                uint64_t cr3 = vmread(VMCS_GUEST_CR3);
                if (vector == 14) {
                    /* #PF: exit_qual = faulting linear address */
                    kprintf("[LINUX] #PF at RIP=0x%llx fault_addr=0x%llx "
                            "ec=0x%x (P=%d W=%d U=%d) CR3=0x%llx\n",
                            (unsigned long long)rip,
                            (unsigned long long)vcpu->last_exit_qual,
                            ec, ec & 1, (ec >> 1) & 1, (ec >> 2) & 1,
                            (unsigned long long)cr3);
                } else {
                    kprintf("[LINUX] Exception #%u ec=0x%x RIP=0x%llx "
                            "CR3=0x%llx GDTR=0x%llx:%x IDTR=0x%llx:%x\n",
                            vector, ec,
                            (unsigned long long)rip,
                            (unsigned long long)cr3,
                            (unsigned long long)vmread(VMCS_GUEST_GDTR_BASE),
                            (uint32_t)vmread(VMCS_GUEST_GDTR_LIMIT),
                            (unsigned long long)vmread(VMCS_GUEST_IDTR_BASE),
                            (uint32_t)vmread(VMCS_GUEST_IDTR_LIMIT));
                }
                exc_log_count++;
            }
        }

        /* #DF = fatal */
        if (vector == 8) {
            kprintf("[LINUX] Double fault at RIP=0x%llx\n",
                    (unsigned long long)vmread(VMCS_GUEST_RIP));
            return -1;
        }

        /* Check if guest has a valid IDT (set up by kernel) */
        uint64_t idtr_base = vmread(VMCS_GUEST_IDTR_BASE);
        bool guest_has_idt = (idtr_base != 0);

        if (vector == 14) {
            /* #PF: page fault */
            uint64_t fault_addr = vcpu->last_exit_qual;

            if (guest_has_idt) {
                /* Guest has IDT — reflect #PF so kernel handles it */
                __asm__ volatile("mov %0, %%cr2" : : "r"(fault_addr));
                uint32_t inject = VMX_INTR_INFO_VALID |
                                  VMX_INTR_INFO_ERROR_CODE_VALID |
                                  VMX_INTR_TYPE_HW_EXCEPTION | 14;
                vmwrite(VMCS_ENTRY_INTR_INFO, inject);
                vmwrite(VMCS_ENTRY_EXCEPTION_ERRCODE, ec);
                return 0;
            }

            /* No guest IDT — diagnose and stop */
            kprintf("[LINUX] #PF with no guest IDT! fault_addr=0x%llx "
                    "RIP=0x%llx ec=0x%x\n",
                    (unsigned long long)fault_addr,
                    (unsigned long long)vmread(VMCS_GUEST_RIP), ec);
            /* Dump instruction at RIP */
            uint64_t rip = vmread(VMCS_GUEST_RIP);
            if (rip < vcpu->guest_memory_size - 8) {
                uint8_t *hva = (uint8_t *)(uintptr_t)(vcpu->guest_memory_base + rip);
                kprintf("[LINUX] Insn at RIP: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                        hva[0], hva[1], hva[2], hva[3],
                        hva[4], hva[5], hva[6], hva[7]);
            }
            kprintf("[LINUX] RSP=0x%llx RSI=0x%llx RDI=0x%llx RBP=0x%llx\n",
                    (unsigned long long)vmread(VMCS_GUEST_RSP),
                    (unsigned long long)vcpu->rsi,
                    (unsigned long long)vcpu->rdi,
                    (unsigned long long)vcpu->rbp);
            kprintf("[LINUX] CR0=0x%llx CR3=0x%llx CR4=0x%llx EFER=0x%llx\n",
                    (unsigned long long)vmread(VMCS_GUEST_CR0),
                    (unsigned long long)vmread(VMCS_GUEST_CR3),
                    (unsigned long long)vmread(VMCS_GUEST_CR4),
                    (unsigned long long)vmread(VMCS_GUEST_EFER));
            return -1;
        }

        if (vector == 13) {
            /* #GP */
            if (guest_has_idt) {
                /* Reflect #GP to guest */
                uint32_t inject = VMX_INTR_INFO_VALID |
                                  VMX_INTR_INFO_ERROR_CODE_VALID |
                                  VMX_INTR_TYPE_HW_EXCEPTION | 13;
                vmwrite(VMCS_ENTRY_INTR_INFO, inject);
                vmwrite(VMCS_ENTRY_EXCEPTION_ERRCODE, ec);
                return 0;
            }
            kprintf("[LINUX] #GP(0x%x) at RIP=0x%llx — no guest IDT\n",
                    ec, (unsigned long long)vmread(VMCS_GUEST_RIP));
            uint64_t rip = vmread(VMCS_GUEST_RIP);
            if (rip < vcpu->guest_memory_size - 8) {
                uint8_t *hva = (uint8_t *)(uintptr_t)(vcpu->guest_memory_base + rip);
                kprintf("[LINUX] Insn at RIP: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                        hva[0], hva[1], hva[2], hva[3],
                        hva[4], hva[5], hva[6], hva[7]);
            }
            return -1;
        }

        /* Reflect other exceptions back to guest if it has an IDT */
        if (guest_has_idt) {
            uint32_t inject = VMX_INTR_INFO_VALID | VMX_INTR_TYPE_HW_EXCEPTION | vector;
            if (has_ec) {
                inject |= VMX_INTR_INFO_ERROR_CODE_VALID;
                vmwrite(VMCS_ENTRY_INTR_INFO, inject);
                vmwrite(VMCS_ENTRY_EXCEPTION_ERRCODE, ec);
            } else {
                vmwrite(VMCS_ENTRY_INTR_INFO, inject);
            }
            return 0;
        }

        /* No IDT and unknown exception — fatal */
        kprintf("[LINUX] Exception #%u with no guest IDT at RIP=0x%llx\n",
                vector, (unsigned long long)vmread(VMCS_GUEST_RIP));
        return -1;
    }

    case 1: /* External interrupt */
        return 0;

    case VMX_EXIT_EPT_VIOLATION: {
        uint64_t gpa = vmread(VMCS_GUEST_PHYS_ADDR);
        return vmx_handle_ept_mmio(vcpu, gpa);
    }

    case VMX_EXIT_EPT_MISCONFIG: {
        uint64_t gpa = vmread(VMCS_GUEST_PHYS_ADDR);
        kprintf("[LINUX] EPT MISCONFIG at GPA=0x%llx RIP=0x%llx\n",
                (unsigned long long)gpa,
                (unsigned long long)vmread(VMCS_GUEST_RIP));
        return -1;
    }

    case 2: /* Triple fault */
        kprintf("[LINUX] Triple fault at RIP=0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_RIP));
        return -1;

    case 33: { /* Invalid guest state */
        kprintf("[LINUX] Invalid guest state at RIP=0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_RIP));
        kprintf("  CR0=0x%llx CR3=0x%llx CR4=0x%llx EFER=0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_CR0),
                (unsigned long long)vmread(VMCS_GUEST_CR3),
                (unsigned long long)vmread(VMCS_GUEST_CR4),
                (unsigned long long)vmread(VMCS_GUEST_EFER));
        kprintf("  CS sel=0x%x ar=0x%x base=0x%llx lim=0x%x\n",
                (uint32_t)vmread(VMCS_GUEST_CS_SELECTOR),
                (uint32_t)vmread(VMCS_GUEST_CS_ACCESS_RIGHTS),
                (unsigned long long)vmread(VMCS_GUEST_CS_BASE),
                (uint32_t)vmread(VMCS_GUEST_CS_LIMIT));
        kprintf("  SS sel=0x%x ar=0x%x DS sel=0x%x ar=0x%x\n",
                (uint32_t)vmread(VMCS_GUEST_SS_SELECTOR),
                (uint32_t)vmread(VMCS_GUEST_SS_ACCESS_RIGHTS),
                (uint32_t)vmread(VMCS_GUEST_DS_SELECTOR),
                (uint32_t)vmread(VMCS_GUEST_DS_ACCESS_RIGHTS));
        kprintf("  TR sel=0x%x ar=0x%x LDTR sel=0x%x ar=0x%x\n",
                (uint32_t)vmread(VMCS_GUEST_TR_SELECTOR),
                (uint32_t)vmread(VMCS_GUEST_TR_ACCESS_RIGHTS),
                (uint32_t)vmread(VMCS_GUEST_LDTR_SELECTOR),
                (uint32_t)vmread(VMCS_GUEST_LDTR_ACCESS_RIGHTS));
        kprintf("  GDTR base=0x%llx lim=0x%x IDTR base=0x%llx lim=0x%x\n",
                (unsigned long long)vmread(VMCS_GUEST_GDTR_BASE),
                (uint32_t)vmread(VMCS_GUEST_GDTR_LIMIT),
                (unsigned long long)vmread(VMCS_GUEST_IDTR_BASE),
                (uint32_t)vmread(VMCS_GUEST_IDTR_LIMIT));
        kprintf("  CR0_SHADOW=0x%llx CR4_SHADOW=0x%llx\n",
                (unsigned long long)vmread(VMCS_CR0_READ_SHADOW),
                (unsigned long long)vmread(VMCS_CR4_READ_SHADOW));
        kprintf("  Activity=%llu Interruptibility=%llu RFLAGS=0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_ACTIVITY_STATE),
                (unsigned long long)vmread(VMCS_GUEST_INTERRUPTIBILITY),
                (unsigned long long)vmread(VMCS_GUEST_RFLAGS));
        kprintf("  Exit qual=0x%llx\n",
                (unsigned long long)vcpu->last_exit_qual);
        return -1;
    }

    case VMX_EXIT_XSETBV:
        /* Validated and kept per vCPU; loaded before the next VM entry.
         * (This used to run the guest's value through XSETBV on the host
         * unchecked, with CR4.OSXSAVE forced on.) */
        vmx_emulate_xsetbv(vcpu);
        return 0;

    case VMX_EXIT_INVD:
        /* INVD always exits. There is no guest-private cache state to
         * discard, so it completes without effect (as in KVM). */
        vmx_skip_instruction();
        return 0;

    case VMX_EXIT_GETSEC:
        /* SMX is hidden from the guest (CPUID above): #UD. */
        vmx_inject_ud();
        return 0;

    case VMX_EXIT_VMCLEAR:
    case VMX_EXIT_VMLAUNCH:
    case VMX_EXIT_VMPTRLD:
    case VMX_EXIT_VMPTRST:
    case VMX_EXIT_VMREAD:
    case VMX_EXIT_VMRESUME:
    case VMX_EXIT_VMWRITE:
    case VMX_EXIT_VMXOFF:
    case VMX_EXIT_VMXON:
    case VMX_EXIT_INVEPT:
    case VMX_EXIT_INVVPID: {
        /* Emulated with nested VMX (nested_vmx=1); else VMX is hidden
         * from the guest (CPUID above): #UD. */
        int r = nvmx_handle_l1_exit(vcpu, reason);
        if (r == NVMX_RES_ERROR)
            return -1;
        if (r == NVMX_RES_NOT_MINE)
            vmx_inject_ud();
        return 0;
    }

    case VMX_EXIT_INVLPG:
        /* INVLPG — TLB invalidation, skip since EPT handles TLB */
        vmx_skip_instruction();
        return 0;

    case VMX_EXIT_PREEMPTION_TIMER:
        /* VMX preemption timer expired — re-arm and check PIT */
        vmwrite(VMCS_PREEMPTION_TIMER, 100000);
        guest_pit_check_timer();
        return 0;

    case VMX_EXIT_INTR_WINDOW:
        /* Guest is now interruptible — injection happens in the run loop */
        return 0;

    default:
        /* Fail closed: an exit this handler does not know may need an
         * emulation it does not do (skipping the instruction used to let
         * the guest step over anything that exited). Stop the guest. */
        kprintf("[LINUX] Unhandled VM exit reason=%u RIP=0x%llx qual=0x%llx"
                " - stopping guest\n",
                reason,
                (unsigned long long)vmread(VMCS_GUEST_RIP),
                (unsigned long long)vcpu->last_exit_qual);
        return -1;
    }
}

/**
 * Run a Linux guest using VMX with EPT.
 * Called from kernel_main.c when multiboot2 modules are present and
 * the CPU supports VMX.
 *
 * @param info   Multiboot2 info pointer
 * @return 0 on success, negative on error
 */
int vmx_run_linux_guest(void *info)
{
    if (!vmx_is_enabled()) {
        kprintf("[LINUX] VMX not enabled\n");
        return -1;
    }

    kprintf("\n=== Linux Guest Boot (VMX) ===\n");

    const vmx_caps_t *caps = vmx_get_caps();
    if (!caps->ept_supported) {
        kprintf("[LINUX] EPT not supported, cannot boot Linux\n");
        return -1;
    }

    /* IMPORTANT: The multiboot2 modules reside in physical memory that may
     * overlap with our guest memory allocation (the page allocator doesn't
     * reserve module pages).  We must save the module data to a temporary
     * buffer BEFORE allocating guest memory.
     *
     * Strategy: iterate modules, save their data, allocate + zero guest
     * memory, then pass the saved data to linux_boot_load.
     */

    /* First, save the multiboot2 module data before it gets overwritten.
     * We parse the multiboot2 tags to find module addresses and copy
     * their contents to temporary buffers. */

    /* Find modules and save their data */
    typedef struct {
        uint8_t *start; uint32_t size; char cmdline[256];
    } saved_mod_t;
    saved_mod_t saved_mods[4];
    memset(&saved_mods, 0, sizeof(saved_mods));
    int mod_count = 0;

    {
        /* Use the multiboot2 parsing to find modules */
        typedef struct { uint32_t type; uint32_t size; } mb2_tag_t;
        typedef struct {
            uint32_t type; uint32_t size;
            uint32_t mod_start; uint32_t mod_end; char cmdline[];
        } mb2_mod_t;

        uint8_t *base = (uint8_t *)info + 8;  /* skip total_size + reserved */
        uint32_t total_size = *(uint32_t *)info;
        uint8_t *end = (uint8_t *)info + total_size;

        /* Pass 1: discover module sizes and source addresses */
        uint8_t *mod_src[4] = {NULL, NULL, NULL, NULL};
        uint32_t mod_sz[4] = {0, 0, 0, 0};
        uint8_t *scan = base;

        while (scan < end) {
            mb2_tag_t *tag = (mb2_tag_t *)scan;
            if (tag->type == 0 || tag->size < 8) break;

            if (tag->type == 3 && mod_count < 4) {  /* MODULE tag */
                mb2_mod_t *mod = (mb2_mod_t *)scan;
                mod_src[mod_count] = (uint8_t *)(uintptr_t)mod->mod_start;
                mod_sz[mod_count] = mod->mod_end - mod->mod_start;

                /* Copy command line */
                int i;
                for (i = 0; i < 255 && mod->cmdline[i]; i++)
                    saved_mods[mod_count].cmdline[i] = mod->cmdline[i];
                saved_mods[mod_count].cmdline[i] = '\0';

                mod_count++;
            }

            /* Advance to next tag (8-byte aligned) */
            scan += (tag->size + 7) & ~7;
        }

        /* Pass 2: allocate ONE contiguous block for all modules to prevent
         * overlap bugs from separate page_alloc_contiguous calls */
        if (mod_count > 0) {
            uint64_t total_bytes = 0;
            uint64_t mod_offset[4] = {0, 0, 0, 0};
            for (int m = 0; m < mod_count; m++) {
                mod_offset[m] = total_bytes;
                /* Page-align each module within the combined buffer */
                total_bytes += ((uint64_t)mod_sz[m] + 4095) & ~4095ULL;
            }

            uint64_t total_pages = total_bytes / 4096;
            uint8_t *combined_buf = (uint8_t *)page_alloc_contiguous(total_pages);
            if (!combined_buf) {
                kprintf("[LINUX] Failed to allocate %llu pages for module save\n",
                        (unsigned long long)total_pages);
                return -1;
            }

            kprintf("[LINUX] Combined module buffer: %llu bytes (%llu pages) at 0x%llx\n",
                    (unsigned long long)total_bytes,
                    (unsigned long long)total_pages,
                    (unsigned long long)(uintptr_t)combined_buf);

            /* Set up destination pointers first */
            for (int m = 0; m < mod_count; m++) {
                saved_mods[m].start = combined_buf + mod_offset[m];
                saved_mods[m].size = mod_sz[m];
            }

            /* Copy modules in REVERSE order (highest source address first).
             * GRUB2 loads modules at increasing physical addresses, and our
             * combined buffer may overlap with later modules' source data.
             * Copying in reverse prevents earlier copies from corrupting
             * later modules' source memory. */
            for (int m = mod_count - 1; m >= 0; m--) {
                memmove(saved_mods[m].start, mod_src[m], mod_sz[m]);
                kprintf("[LINUX] Saved module %d: %u bytes from 0x%llx to 0x%llx\n",
                        m, mod_sz[m],
                        (unsigned long long)(uintptr_t)mod_src[m],
                        (unsigned long long)(uintptr_t)saved_mods[m].start);
            }
        }
    }

    if (mod_count == 0) {
        kprintf("[LINUX] No modules found!\n");
        return -1;
    }

    /* Verify saved kernel has valid bzImage header */
    if (saved_mods[0].size >= 0x260) {
        uint32_t magic = *(uint32_t *)(saved_mods[0].start + 0x202);
        kprintf("[LINUX] Saved kernel bzImage magic: 0x%08x %s\n",
                magic, (magic == 0x53726448) ? "(OK)" : "(BAD!)");

        /* Check ZSTD/GZIP compressed payload */
        linux_setup_header_t *shdr = (linux_setup_header_t *)(saved_mods[0].start + 0x1F1);
        uint8_t sects = shdr->setup_sects ? shdr->setup_sects : 4;
        uint32_t setup_sz = (sects + 1) * 512;
        uint32_t pay_off = shdr->payload_offset;
        uint32_t pay_len = shdr->payload_length;
        kprintf("[LINUX] payload_offset=%u payload_length=%u init_size=%u\n",
                pay_off, pay_len, shdr->init_size);
        kprintf("[LINUX] pref_address=0x%llx relocatable=%d kernel_alignment=0x%x\n",
                (unsigned long long)shdr->pref_address,
                shdr->relocatable_kernel, shdr->kernel_alignment);

        /* Check compressed data magic at kernel_payload + payload_offset */
        uint8_t *comp_data = saved_mods[0].start + setup_sz + pay_off;
        kprintf("[LINUX] Compressed data first 16 bytes:\n");
        kprintf("[LINUX]   %02x %02x %02x %02x %02x %02x %02x %02x "
                "%02x %02x %02x %02x %02x %02x %02x %02x\n",
                comp_data[0], comp_data[1], comp_data[2], comp_data[3],
                comp_data[4], comp_data[5], comp_data[6], comp_data[7],
                comp_data[8], comp_data[9], comp_data[10], comp_data[11],
                comp_data[12], comp_data[13], comp_data[14], comp_data[15]);
        /* ZSTD magic = 0xFD2FB528, GZIP magic = 0x1F 0x8B */
        if (comp_data[0] == 0x28 && comp_data[1] == 0xB5 &&
            comp_data[2] == 0x2F && comp_data[3] == 0xFD) {
            kprintf("[LINUX] Compression: ZSTD (magic OK)\n");
            /* Parse ZSTD frame header */
            uint8_t fhd = comp_data[4];
            kprintf("[LINUX] ZSTD Frame_Header_Descriptor=0x%02x: "
                    "DID_flag=%d Checksum=%d SingleSeg=%d FCS_flag=%d\n",
                    fhd, fhd & 3, (fhd >> 2) & 1, (fhd >> 5) & 1, (fhd >> 6) & 3);
            if (!((fhd >> 5) & 1)) {
                /* Has window descriptor */
                uint8_t wd = comp_data[5];
                int exponent = wd >> 3;
                int mantissa = wd & 0x7;
                int wlog = 10 + exponent;
                uint64_t wbase = 1ULL << wlog;
                uint64_t wsize = wbase + (wbase / 8) * mantissa;
                kprintf("[LINUX] ZSTD Window: desc=0x%02x exp=%d mant=%d "
                        "windowLog=%d windowSize=%llu (%lluMB)\n",
                        wd, exponent, mantissa, wlog,
                        (unsigned long long)wsize,
                        (unsigned long long)(wsize >> 20));
            }
        } else if (comp_data[0] == 0x1F && comp_data[1] == 0x8B)
            kprintf("[LINUX] Compression: GZIP\n");
        else
            kprintf("[LINUX] Compression: UNKNOWN (may be corrupt!)\n");
    }

    /* Check if module[2] is a pre-decompressed vmlinux ELF.
     * If present, we bypass the bzImage decompressor entirely and load
     * the ELF segments directly into guest memory in 64-bit long mode. */
    bool have_vmlinux_elf = false;
    if (mod_count >= 3 && saved_mods[2].size > 4) {
        uint32_t elf_magic = *(uint32_t *)saved_mods[2].start;
        kprintf("[LINUX] Module 2 ELF check: first 4 bytes = 0x%02x 0x%02x 0x%02x 0x%02x "
                "(magic=0x%08x, expect 0x464c457f)\n",
                saved_mods[2].start[0], saved_mods[2].start[1],
                saved_mods[2].start[2], saved_mods[2].start[3],
                elf_magic);
        if (elf_magic == 0x464C457F) {  /* "\x7fELF" */
            have_vmlinux_elf = true;
            kprintf("[LINUX] Module 2 is ELF vmlinux (%u bytes) - direct 64-bit boot\n",
                    saved_mods[2].size);
        }
    } else {
        kprintf("[LINUX] No vmlinux ELF module (mod_count=%d, mod2_size=%u)\n",
                mod_count, (mod_count >= 3) ? saved_mods[2].size : 0);
    }

    /* Allocate guest memory */
    uint64_t guest_mem_size = 512ULL * 1024 * 1024;
    uint64_t guest_pages = guest_mem_size / 4096;
    void *guest_mem = (void *)page_alloc_contiguous(guest_pages);
    if (!guest_mem) {
        kprintf("[LINUX] Failed to allocate %lluMB guest memory\n",
                (unsigned long long)(guest_mem_size >> 20));
        return -1;
    }
    memset(guest_mem, 0, guest_mem_size);
    uint64_t guest_mem_base = virt_to_phys(guest_mem);
    g_linux_guest_mem_base = guest_mem_base;

    /* SECURITY: publish the guest-RAM window before any VirtIO backend can
     * see a descriptor. EPT maps GPA 0 -> guest_mem (not an identity map), so
     * the backends must translate GPAs through this window and reject any
     * address outside [0, guest_mem_size). Without it, descriptor addresses
     * were dereferenced as raw host addresses (guest -> hypervisor escape).
     * Matches the SVM/NPT path in kernel_main.c. */
    guest_mem_window_set((uint64_t)(uintptr_t)guest_mem, guest_mem_size);
    kprintf("[LINUX] Guest memory: %lluMB at HPA 0x%llx\n",
            (unsigned long long)(guest_mem_size >> 20),
            (unsigned long long)guest_mem_base);

    /* Set up EPT identity map */
    uint64_t eptp = setup_ept_for_linux(guest_mem_base, guest_mem_size);
    if (!eptp) {
        kprintf("[LINUX] Failed to set up EPT\n");
        return -1;
    }

    /* Load boot_params, cmdline, E820 map from bzImage (module 0).
     * Even when using vmlinux.bin directly, we still need boot_params
     * from the bzImage setup header. */
    linux_boot_info_t lbi;
    int ret = linux_boot_load_raw(
        saved_mods[0].start, saved_mods[0].size,
        saved_mods[0].cmdline[0] ? saved_mods[0].cmdline : NULL,
        (mod_count >= 2) ? saved_mods[1].start : NULL,
        (mod_count >= 2) ? saved_mods[1].size : 0,
        (uint8_t *)guest_mem, guest_mem_size,
        NULL, &lbi);
    if (ret != 0) {
        kprintf("[LINUX] Failed to load kernel: %d\n", ret);
        return ret;
    }

    /* Entry point and VMCS mode depend on whether we have vmlinux ELF */
    uint64_t guest_entry = lbi.entry_point;

    if (have_vmlinux_elf) {
        /* ================================================================
         * DIRECT VMLINUX.BIN ELF LOADING — bypass bzImage decompressor
         * ================================================================
         * Parse ELF64 LOAD segments, copy to guest physical addresses,
         * build identity-mapped page tables, enter in 64-bit long mode.
         */
        typedef struct {
            uint32_t p_type;
            uint32_t p_flags;
            uint64_t p_offset;
            uint64_t p_vaddr;
            uint64_t p_paddr;
            uint64_t p_filesz;
            uint64_t p_memsz;
            uint64_t p_align;
        } elf64_phdr_t;

        typedef struct {
            uint8_t  e_ident[16];
            uint16_t e_type;
            uint16_t e_machine;
            uint32_t e_version;
            uint64_t e_entry;
            uint64_t e_phoff;
            uint64_t e_shoff;
            uint32_t e_flags;
            uint16_t e_ehsize;
            uint16_t e_phentsize;
            uint16_t e_phnum;
            uint16_t e_shentsize;
            uint16_t e_shnum;
            uint16_t e_shstrndx;
        } elf64_ehdr_t;

        uint8_t *elf_data = saved_mods[2].start;
        elf64_ehdr_t *ehdr = (elf64_ehdr_t *)elf_data;

        if (ehdr->e_ident[4] != 2 || ehdr->e_machine != 62) {
            kprintf("[LINUX] Not a 64-bit x86 ELF!\n");
            return -1;
        }

        guest_entry = ehdr->e_entry;
        /* The ELF entry is a virtual address like 0x1000080; the physical
         * address is obtained by masking off the kernel base (0xFFFFFFFF80000000)
         * or reading from phdr. For vmlinux, entry phys = entry & 0x3FFFFFFF
         * since the kernel text maps at -2GB virtual → 0x1000000 physical */
        uint64_t entry_phys = guest_entry;
        if (entry_phys > 0xFFFFFFFF00000000ULL)
            entry_phys = entry_phys - 0xFFFFFFFF80000000ULL;

        kprintf("[LINUX] ELF entry: virt=0x%llx phys=0x%llx\n",
                (unsigned long long)guest_entry,
                (unsigned long long)entry_phys);
        kprintf("[LINUX] ELF phnum=%u phoff=0x%llx\n",
                ehdr->e_phnum, (unsigned long long)ehdr->e_phoff);

        /* Load LOAD segments into guest physical memory */
        uint64_t max_phys = 0;
        for (int i = 0; i < ehdr->e_phnum; i++) {
            elf64_phdr_t *phdr = (elf64_phdr_t *)
                (elf_data + ehdr->e_phoff + i * ehdr->e_phentsize);
            if (phdr->p_type != 1)  /* PT_LOAD */
                continue;
            if (phdr->p_paddr + phdr->p_memsz > guest_mem_size) {
                kprintf("[LINUX] ELF segment %d exceeds guest memory "
                        "(paddr=0x%llx memsz=0x%llx)\n",
                        i, (unsigned long long)phdr->p_paddr,
                        (unsigned long long)phdr->p_memsz);
                return -1;
            }
            kprintf("[LINUX] LOAD seg %d: paddr=0x%llx filesz=0x%llx "
                    "memsz=0x%llx flags=0x%x\n",
                    i, (unsigned long long)phdr->p_paddr,
                    (unsigned long long)phdr->p_filesz,
                    (unsigned long long)phdr->p_memsz,
                    phdr->p_flags);
            /* Copy file data */
            memcpy((uint8_t *)guest_mem + phdr->p_paddr,
                   elf_data + phdr->p_offset, phdr->p_filesz);
            /* Zero BSS (memsz > filesz) — guest_mem already zeroed */
            if (phdr->p_paddr + phdr->p_memsz > max_phys)
                max_phys = phdr->p_paddr + phdr->p_memsz;
        }
        kprintf("[LINUX] ELF loaded, highest phys: 0x%llx (%lluMB)\n",
                (unsigned long long)max_phys,
                (unsigned long long)(max_phys >> 20));

        /* Verify ELF entry point data */
        uint8_t *ep = (uint8_t *)guest_mem + entry_phys;
        kprintf("[LINUX] Data at entry (GPA 0x%llx): %02x %02x %02x %02x\n",
                (unsigned long long)entry_phys,
                ep[0], ep[1], ep[2], ep[3]);

        /* Build identity-mapped guest page tables at GPA 0x70000.
         * We need to map 0 to guest_mem_size using 2MB pages.
         * Page table layout:
         *   0x70000: PML4 (1 page)
         *   0x71000: PDPT (1 page, maps first 512GB)
         *   0x72000+: PD tables (1 page per GB, each has 512 2MB entries)
         */
        #define GUEST_PT_BASE  0x70000ULL
        uint64_t *pml4 = (uint64_t *)((uint8_t *)guest_mem + GUEST_PT_BASE);
        uint64_t *pdpt = (uint64_t *)((uint8_t *)guest_mem + GUEST_PT_BASE + 0x1000);
        memset(pml4, 0, 4096);
        memset(pdpt, 0, 4096);

        /* PML4[0] → PDPT (identity map low 512GB) */
        pml4[0] = (GUEST_PT_BASE + 0x1000) | 0x3;  /* Present + RW */

        /* How many GB to map */
        uint64_t gb_needed = (guest_mem_size + (1ULL << 30) - 1) >> 30;
        if (gb_needed > 4) gb_needed = 4;  /* Map at most 4GB */
        kprintf("[LINUX] Building guest page tables: %llu GB identity map\n",
                (unsigned long long)gb_needed);

        for (uint64_t g = 0; g < gb_needed; g++) {
            uint64_t pd_gpa = GUEST_PT_BASE + 0x2000 + g * 0x1000;
            uint64_t *pd = (uint64_t *)((uint8_t *)guest_mem + pd_gpa);
            memset(pd, 0, 4096);

            /* PDPT[g] → PD */
            pdpt[g] = pd_gpa | 0x3;  /* Present + RW */

            /* Fill PD with 2MB page entries */
            for (int j = 0; j < 512; j++) {
                uint64_t phys_addr = (g << 30) | ((uint64_t)j << 21);
                if (phys_addr >= guest_mem_size)
                    break;
                /* 2MB page: Present + RW + PS (bit 7) */
                pd[j] = phys_addr | 0x83;
            }
        }

        /* Also map the higher-half kernel virtual addresses.
         * Linux vmlinux uses virtual addresses like 0xFFFFFFFF81000000
         * which map to physical 0x1000000. The virtual address space layout:
         *   0xFFFFFFFF80000000 → phys 0x0 (kernel text base, -2GB)
         * PML4 index for 0xFFFFFFFF80000000 = (addr >> 39) & 0x1FF = 511
         * PDPT index = (addr >> 30) & 0x1FF = 510
         */
        uint64_t kernel_pdpt_gpa = GUEST_PT_BASE + 0x2000 + gb_needed * 0x1000;
        uint64_t *kernel_pdpt = (uint64_t *)((uint8_t *)guest_mem + kernel_pdpt_gpa);
        memset(kernel_pdpt, 0, 4096);
        pml4[511] = kernel_pdpt_gpa | 0x3;  /* PML4[511] → kernel PDPT */

        /* PDPT[510] and PDPT[511] need PD tables mapping kernel physical memory.
         * 0xFFFFFFFF80000000 → PDPT index 510 → maps phys 0x00000000 - 0x3FFFFFFF
         * 0xFFFFFFFFC0000000 → PDPT index 511 → maps phys 0x40000000 - 0x7FFFFFFF
         */
        for (int k = 0; k < 2; k++) {
            uint64_t kpd_gpa = kernel_pdpt_gpa + 0x1000 + k * 0x1000;
            uint64_t *kpd = (uint64_t *)((uint8_t *)guest_mem + kpd_gpa);
            memset(kpd, 0, 4096);
            kernel_pdpt[510 + k] = kpd_gpa | 0x3;

            for (int j = 0; j < 512; j++) {
                uint64_t phys_addr = ((uint64_t)k << 30) | ((uint64_t)j << 21);
                if (phys_addr >= guest_mem_size)
                    break;
                kpd[j] = phys_addr | 0x83;  /* 2MB page */
            }
        }

        kprintf("[LINUX] Guest page tables at GPA 0x%llx (PML4)\n",
                (unsigned long long)GUEST_PT_BASE);

        /* Build a 64-bit GDT at GPA 0x1000 (overwrite the 32-bit one):
         *   0x00: null
         *   0x08: 64-bit code (unused, placeholder)
         *   0x10: __KERNEL_CS — 64-bit code, L=1, D=0
         *   0x18: __KERNEL_DS — 64-bit data
         */
        uint64_t *gdt = (uint64_t *)((uint8_t *)guest_mem + LINUX_GDT_ADDR);
        gdt[0] = 0;
        /* Entry 1 (0x08): 32-bit code (keep for compatibility) */
        gdt[1] = 0x00CF9A000000FFFFULL;
        /* Entry 2 (0x10): __KERNEL_CS — 64-bit code, L=1, D=0 */
        gdt[2] = 0x00AF9A000000FFFFULL;  /* L=1, G=1, P=1, S=1, Type=0xA */
        /* Entry 3 (0x18): __KERNEL_DS — 64-bit data */
        gdt[3] = 0x00CF92000000FFFFULL;  /* G=1, B=1, P=1, S=1, Type=0x2 */

        /* Use entry_phys for RIP (identity-mapped physical address) */
        guest_entry = entry_phys;
    }

    /* Build ACPI tables */
    uint64_t rsdp_addr = guest_acpi_build((uint8_t *)guest_mem, 1);
    linux_boot_params_t *bp = (linux_boot_params_t *)
        ((uint8_t *)guest_mem + LINUX_BOOT_PARAMS_ADDR);
    bp->acpi_rsdp_addr = rsdp_addr;

    /* Initialize VirtIO-blk if disk image module present (module 3, cmdline "disk") */
    extern int guest_virtio_blk_init(void *disk_data, size_t disk_size);
    if (mod_count >= 4 && saved_mods[3].size > 0) {
        kprintf("[LINUX] Disk image module: %u bytes\n", saved_mods[3].size);
        guest_virtio_blk_init(saved_mods[3].start, saved_mods[3].size);
    }

    /* Initialize VirtIO-net (sink mode) for Linux guest networking */
    extern int guest_virtio_net_init(const uint8_t *mac);
    guest_virtio_net_init(NULL);

    /* Create and configure vCPU */
    vmx_vcpu_t *vcpu = vmx_vcpu_create();
    if (!vcpu) {
        kprintf("[LINUX] Failed to create VMX vCPU\n");
        return -1;
    }

    if (vmx_vmcs_init(vcpu) != 0) {
        kprintf("[LINUX] VMCS init failed\n");
        vmx_vcpu_destroy(vcpu);
        return -1;
    }

    vmx_vmptrld(vcpu->vmcs_pa);

    /* --- Enable additional secondary proc-based controls --- */
    {
        const vmx_caps_t *caps2 = vmx_get_caps();
        uint32_t proc2 = (uint32_t)vmread(VMCS_PROC_BASED_CTLS2);
        proc2 |= VMX_PROC2_RDTSCP | VMX_PROC2_INVPCID |
                 VMX_PROC2_XSAVES_XRSTORS;
        proc2 = vmx_adjust_controls(proc2,
                                    caps2->proc_based_ctls2_0,
                                    caps2->proc_based_ctls2_1);
        vmwrite(VMCS_PROC_BASED_CTLS2, proc2);
        kprintf("[LINUX] Secondary controls: 0x%08x (RDTSCP=%d INVPCID=%d XSAVES=%d)\n",
                proc2,
                !!(proc2 & VMX_PROC2_RDTSCP),
                !!(proc2 & VMX_PROC2_INVPCID),
                !!(proc2 & VMX_PROC2_XSAVES_XRSTORS));
    }

    if (have_vmlinux_elf) {
        /* ================================================================
         * VMCS setup for 64-bit long mode (direct vmlinux entry)
         * ================================================================ */
        const vmx_caps_t *caps2 = vmx_get_caps();

        /* CR0: PE + PG + NE + ET (paging enabled for long mode).
         * Mask the fixed0 bits so the guest can write CR0 freely
         * without #GP from required bits (NE, ET, etc). */
        uint64_t guest_visible_cr0 = CR0_PE | CR0_PG | CR0_NE | CR0_WP;
        uint64_t guest_cr0 = guest_visible_cr0 | caps2->cr0_fixed0;
        vmwrite(VMCS_GUEST_CR0, guest_cr0);
        vmwrite(VMCS_CR0_READ_SHADOW, guest_visible_cr0);
        vmwrite(VMCS_CR0_GUEST_HOST_MASK, caps2->cr0_fixed0);

        /* CR3: guest page tables */
        vmwrite(VMCS_GUEST_CR3, GUEST_PT_BASE);

        /* CR4: PAE required for long mode.
         * Mask the fixed0 bits (VMXE etc.) so the guest can write CR4
         * without #GP from VMX-required bits the guest doesn't know about. */
        uint64_t guest_visible_cr4 = CR4_PAE | CR4_PGE | CR4_PSE;
        uint64_t guest_cr4 = guest_visible_cr4 | caps2->cr4_fixed0;
        vmwrite(VMCS_GUEST_CR4, guest_cr4);
        vmwrite(VMCS_CR4_READ_SHADOW, guest_visible_cr4);
        vmwrite(VMCS_CR4_GUEST_HOST_MASK, caps2->cr4_fixed0);

        /* EFER: LME + LMA (long mode active) + SCE (syscall enable) */
        vmwrite(VMCS_GUEST_EFER, (1ULL << 8) | (1ULL << 10) | (1ULL << 0));

        /* VM-entry controls: must set IA-32e mode guest */
        uint32_t entry_ctls = (uint32_t)vmread(VMCS_ENTRY_CTLS);
        entry_ctls |= (1U << 9);  /* IA-32e mode guest */
        entry_ctls = vmx_adjust_controls(entry_ctls,
                                         caps2->entry_ctls_0,
                                         caps2->entry_ctls_1);
        vmwrite(VMCS_ENTRY_CTLS, entry_ctls);

        /* 64-bit code segment: L=1, D=0 */
        #define AR_CODE64 0xA09B  /* G=1, L=1, D=0, P=1, S=1, Type=0xB */
        #define AR_DATA64 0xC093  /* G=1, B=1, P=1, S=1, Type=0x3 */

        /* CS: selector 0x10 (__KERNEL_CS) */
        vmwrite(VMCS_GUEST_CS_SELECTOR, 0x10);
        vmwrite(VMCS_GUEST_CS_BASE, 0);
        vmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_CS_ACCESS_RIGHTS, AR_CODE64);

        /* SS: selector 0x18 (__KERNEL_DS) */
        vmwrite(VMCS_GUEST_SS_SELECTOR, 0x18);
        vmwrite(VMCS_GUEST_SS_BASE, 0);
        vmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_SS_ACCESS_RIGHTS, AR_DATA64);

        /* DS, ES, FS, GS: data segments */
        vmwrite(VMCS_GUEST_DS_SELECTOR, 0x18);
        vmwrite(VMCS_GUEST_DS_BASE, 0);
        vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_DS_ACCESS_RIGHTS, AR_DATA64);

        vmwrite(VMCS_GUEST_ES_SELECTOR, 0x18);
        vmwrite(VMCS_GUEST_ES_BASE, 0);
        vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_ES_ACCESS_RIGHTS, AR_DATA64);

        vmwrite(VMCS_GUEST_FS_SELECTOR, 0);
        vmwrite(VMCS_GUEST_FS_BASE, 0);
        vmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_FS_ACCESS_RIGHTS, AR_DATA64);

        vmwrite(VMCS_GUEST_GS_SELECTOR, 0);
        vmwrite(VMCS_GUEST_GS_BASE, 0);
        vmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_GS_ACCESS_RIGHTS, AR_DATA64);

        /* LDTR: unusable */
        vmwrite(VMCS_GUEST_LDTR_SELECTOR, 0);
        vmwrite(VMCS_GUEST_LDTR_BASE, 0);
        vmwrite(VMCS_GUEST_LDTR_LIMIT, 0);
        vmwrite(VMCS_GUEST_LDTR_ACCESS_RIGHTS, VMX_SEG_AR_UNUSABLE);

        /* TR: 64-bit busy TSS */
        vmwrite(VMCS_GUEST_TR_SELECTOR, 0);
        vmwrite(VMCS_GUEST_TR_BASE, 0);
        vmwrite(VMCS_GUEST_TR_LIMIT, 0xFFFF);
        vmwrite(VMCS_GUEST_TR_ACCESS_RIGHTS, 0x8B);

        /* GDTR: 4 entries */
        vmwrite(VMCS_GUEST_GDTR_BASE, LINUX_GDT_ADDR);
        vmwrite(VMCS_GUEST_GDTR_LIMIT, 31);  /* 4 entries * 8 - 1 */

        vmwrite(VMCS_GUEST_IDTR_BASE, 0);
        vmwrite(VMCS_GUEST_IDTR_LIMIT, 0xFFFF);

        /* RIP = physical entry point, RSP = stack, RFLAGS = reserved bit */
        vmwrite(VMCS_GUEST_RIP, guest_entry);
        vmwrite(VMCS_GUEST_RSP, 0x0000F000);
        vmwrite(VMCS_GUEST_RFLAGS, 0x2);

        kprintf("[LINUX] 64-bit mode: CR0=0x%llx CR3=0x%llx CR4=0x%llx EFER=0x%llx\n",
                (unsigned long long)vmread(VMCS_GUEST_CR0),
                (unsigned long long)vmread(VMCS_GUEST_CR3),
                (unsigned long long)vmread(VMCS_GUEST_CR4),
                (unsigned long long)vmread(VMCS_GUEST_EFER));
        kprintf("[LINUX] CR0: mask=0x%llx shadow=0x%llx | "
                "CR4: mask=0x%llx shadow=0x%llx\n",
                (unsigned long long)vmread(VMCS_CR0_GUEST_HOST_MASK),
                (unsigned long long)vmread(VMCS_CR0_READ_SHADOW),
                (unsigned long long)vmread(VMCS_CR4_GUEST_HOST_MASK),
                (unsigned long long)vmread(VMCS_CR4_READ_SHADOW));
    } else {
        /* ================================================================
         * VMCS setup for 32-bit protected mode (bzImage entry)
         * ================================================================ */
        const vmx_caps_t *caps2 = vmx_get_caps();
        uint64_t guest_cr0 = caps2->cr0_fixed0 | CR0_PE | CR0_NE;
        guest_cr0 &= ~CR0_PG;
        vmwrite(VMCS_GUEST_CR0, guest_cr0);
        vmwrite(VMCS_CR0_READ_SHADOW, CR0_PE | CR0_NE);
        vmwrite(VMCS_CR0_GUEST_HOST_MASK,
                CR0_PE | CR0_PG | CR0_WP | CR0_NE | CR0_CD | CR0_NW);

        vmwrite(VMCS_GUEST_CR4, caps2->cr4_fixed0);
        vmwrite(VMCS_CR4_READ_SHADOW, 0);
        vmwrite(VMCS_CR4_GUEST_HOST_MASK,
                CR4_PAE | CR4_PSE | CR4_PGE | CR4_VMXE);

        #define AR_CODE32 0xC09B
        #define AR_DATA32 0xC093

        vmwrite(VMCS_GUEST_CS_SELECTOR, 0x08);
        vmwrite(VMCS_GUEST_CS_BASE, 0);
        vmwrite(VMCS_GUEST_CS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_CS_ACCESS_RIGHTS, AR_CODE32);

        vmwrite(VMCS_GUEST_SS_SELECTOR, 0x10);
        vmwrite(VMCS_GUEST_SS_BASE, 0);
        vmwrite(VMCS_GUEST_SS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_SS_ACCESS_RIGHTS, AR_DATA32);

        vmwrite(VMCS_GUEST_DS_SELECTOR, 0x10);
        vmwrite(VMCS_GUEST_DS_BASE, 0);
        vmwrite(VMCS_GUEST_DS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_DS_ACCESS_RIGHTS, AR_DATA32);

        vmwrite(VMCS_GUEST_ES_SELECTOR, 0x10);
        vmwrite(VMCS_GUEST_ES_BASE, 0);
        vmwrite(VMCS_GUEST_ES_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_ES_ACCESS_RIGHTS, AR_DATA32);

        vmwrite(VMCS_GUEST_FS_SELECTOR, 0x10);
        vmwrite(VMCS_GUEST_FS_BASE, 0);
        vmwrite(VMCS_GUEST_FS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_FS_ACCESS_RIGHTS, AR_DATA32);

        vmwrite(VMCS_GUEST_GS_SELECTOR, 0x10);
        vmwrite(VMCS_GUEST_GS_BASE, 0);
        vmwrite(VMCS_GUEST_GS_LIMIT, 0xFFFFFFFF);
        vmwrite(VMCS_GUEST_GS_ACCESS_RIGHTS, AR_DATA32);

        vmwrite(VMCS_GUEST_LDTR_SELECTOR, 0);
        vmwrite(VMCS_GUEST_LDTR_BASE, 0);
        vmwrite(VMCS_GUEST_LDTR_LIMIT, 0);
        vmwrite(VMCS_GUEST_LDTR_ACCESS_RIGHTS, VMX_SEG_AR_UNUSABLE);

        vmwrite(VMCS_GUEST_TR_SELECTOR, 0);
        vmwrite(VMCS_GUEST_TR_BASE, 0);
        vmwrite(VMCS_GUEST_TR_LIMIT, 0xFFFF);
        vmwrite(VMCS_GUEST_TR_ACCESS_RIGHTS, 0x8B);

        vmwrite(VMCS_GUEST_GDTR_BASE, LINUX_GDT_ADDR);
        vmwrite(VMCS_GUEST_GDTR_LIMIT, 23);

        vmwrite(VMCS_GUEST_IDTR_BASE, 0);
        vmwrite(VMCS_GUEST_IDTR_LIMIT, 0xFFFF);

        vmwrite(VMCS_GUEST_RIP, (uint32_t)lbi.entry_point);
        vmwrite(VMCS_GUEST_RSP, 0x0000F000);
        vmwrite(VMCS_GUEST_RFLAGS, 0x2);
        vmwrite(VMCS_GUEST_EFER, 0);
    }

    /* --- EPT --- */
    vmwrite(VMCS_EPTP, eptp);

    /* Only intercept #DF (8) — let guest handle #PF and #GP via its own IDT */
    vmwrite(VMCS_EXCEPTION_BITMAP, (1U << 8));

    /* --- VMX Preemption Timer --- */
    /* Enable the preemption timer so we get periodic VM exits even during
     * tight guest loops (e.g., timer calibration).  This ensures we can
     * check the PIT and deliver timer interrupts. */
    {
        uint32_t pin_ctls = (uint32_t)vmread(VMCS_PIN_BASED_CTLS);
        const vmx_caps_t *caps_pin = vmx_get_caps();
        pin_ctls |= VMX_PIN_PREEMPTION_TIMER;
        pin_ctls = vmx_adjust_controls(pin_ctls,
                                       caps_pin->pin_based_ctls_0,
                                       caps_pin->pin_based_ctls_1);
        vmwrite(VMCS_PIN_BASED_CTLS, pin_ctls);
        /* Set timer value — decrements at TSC rate / 2^timer_rate.
         * A value of ~100000 gives ~10-50 microsecond preemption intervals. */
        vmwrite(VMCS_PREEMPTION_TIMER, 100000);
        /* Save preemption timer on exit so we can re-arm it */
        uint32_t exit_ctls = (uint32_t)vmread(VMCS_EXIT_CTLS);
        exit_ctls |= VMX_EXIT_SAVE_PREEMPT_TIMER;
        exit_ctls = vmx_adjust_controls(exit_ctls,
                                        caps_pin->exit_ctls_0,
                                        caps_pin->exit_ctls_1);
        vmwrite(VMCS_EXIT_CTLS, exit_ctls);
        kprintf("[LINUX] VMX preemption timer enabled (initial=%u)\n", 100000);
    }

    /* --- VMCS MSR Load/Store Areas (SYSCALL/SYSRET support) ---
     * STAR, LSTAR, CSTAR, SFMASK, and KERNEL_GS_BASE are not
     * automatically saved/restored by VMX.  Without this, the guest's
     * LSTAR value isn't loaded on VM entry, so SYSCALL from userspace
     * jumps to address 0 → double fault. */
    {
        /* VM-exit MSR-load area: host values (all 0 — we're bare-metal,
         * don't use SYSCALL in our hypervisor code) */
        /* g_vmexit_msr_load already zero-initialized */

        /* Guest values start at 0 — updated by WRMSR handler + pre-entry sync */

        /* Set VMCS MSR load/store addresses (physical, 16-byte aligned) */
        uint64_t entry_load_pa = virt_to_phys(g_vmentry_msr_load);
        uint64_t exit_store_pa = virt_to_phys(g_vmexit_msr_store);
        uint64_t exit_load_pa  = virt_to_phys(g_vmexit_msr_load);

        kprintf("[LINUX] MSR areas: entry_load=0x%llx exit_store=0x%llx "
                "exit_load=0x%llx\n",
                (unsigned long long)entry_load_pa,
                (unsigned long long)exit_store_pa,
                (unsigned long long)exit_load_pa);

        /* TSC_AUX exists if the CPU has RDTSCP or RDPID; the host's
         * value is restored on exit. */
        {
            cpuid_regs_t r7, r81;
            cpuid(7, 0, &r7);
            cpuid(0x80000001, 0, &r81);
            if ((r81.edx & (1U << 27)) || (r7.ecx & (1U << 22))) {
                g_vmx_msr_area_used = VMX_MSR_AREA_COUNT;
                g_vmexit_msr_load[VMX_MSR_AREA_TSC_AUX].value =
                    rdmsr(0xC0000103);
            } else {
                g_vmx_msr_area_used = VMX_MSR_AREA_COUNT - 1;
            }
        }

        vmwrite(VMCS_ENTRY_MSR_LOAD_ADDR, entry_load_pa);
        vmwrite(VMCS_ENTRY_MSR_LOAD_COUNT, g_vmx_msr_area_used);

        vmwrite(VMCS_EXIT_MSR_STORE_ADDR, exit_store_pa);
        vmwrite(VMCS_EXIT_MSR_STORE_COUNT, g_vmx_msr_area_used);

        vmwrite(VMCS_EXIT_MSR_LOAD_ADDR, exit_load_pa);
        vmwrite(VMCS_EXIT_MSR_LOAD_COUNT, g_vmx_msr_area_used);

        kprintf("[LINUX] VMCS MSR load/store areas configured (%d MSRs: "
                "STAR/LSTAR/CSTAR/SFMASK/KERNEL_GS_BASE[/TSC_AUX])\n",
                (int)g_vmx_msr_area_used);
    }

    /* Set RSI = boot_params address (Linux boot protocol) */
    vcpu->rsi = LINUX_BOOT_PARAMS_ADDR;

    /* Mark as Linux guest */
    vcpu->linux_guest = true;
    vcpu->guest_memory_base = guest_mem_base;
    vcpu->guest_memory_size = guest_mem_size;

    kprintf("[LINUX] Entering guest at 0x%llx (%s mode), boot_params at 0x%x\n",
            (unsigned long long)guest_entry,
            have_vmlinux_elf ? "64-bit" : "32-bit",
            LINUX_BOOT_PARAMS_ADDR);

    /* Run the guest */
    uint64_t max_exits = 500000000;
    uint64_t exit_nr = 0;
    int result;
    uint64_t exit_hist[64];
    memset(exit_hist, 0, sizeof(exit_hist));
    uint64_t *gprs = (uint64_t *)&vcpu->rax;
    g_current_gprs = gprs;

    vmx_vmptrld(vcpu->vmcs_pa);
    uint64_t injected_count = 0;

    /* Nested VMX for this guest: off unless the hypervisor's (signed)
     * command line has nested_vmx=1. The guest then sees VMX in CPUID,
     * IA32_FEATURE_CONTROL and the VMX capability MSRs, and may run its
     * own guests (vmx_nested.c). */
    /* The guest's LAPIC timer counts at the crystal clock of the guest's
     * CPUID leaf 15H. */
    {
        cpuid_regs_t r15 = { 0 };
        cpuid_regs_t r0;
        cpuid(0, 0, &r0);
        if (r0.eax >= 0x15)
            cpuid(0x15, 0, &r15);
        vmx_linux_cpuid15(&r15);
        guest_lapic_timer_set_ratio(r15.ebx, r15.eax);
        kprintf("[LINUX] LAPIC timer: %u TSC ticks per %u timer ticks (CPUID 15H)\n",
                r15.ebx, r15.eax);
    }

    if (cmdline_has_token(multiboot2_get_cmdline((multiboot2_info_t *)info),
                          "nested_vmx=1")) {
        if (!caps->unrestricted_guest)
            kprintf("[LINUX] nested_vmx=1: not offered (nested VMX needs "
                    "EPT and unrestricted guest)\n");
        else if (nvmx_enable(vcpu) != 0)
            kprintf("[LINUX] nested_vmx=1: nested VMX setup failed\n");
        else {
            nvmx_set_msr_ops(vmx_guest_rdmsr, vmx_guest_wrmsr);
            /* Linux's KVM as L1: its timer interrupt was pending at every
             * VMRESUME under the runner's KVM, L2 never ran. */
            nvmx_set_l2_slice(vcpu, 1ULL << 21);
            kprintf("[LINUX] Nested VMX on (nested_vmx=1): the guest sees VMX\n");
        }
    } else {
        kprintf("[LINUX] Nested VMX off (enable with nested_vmx=1)\n");
    }

    do {
        long entry_result;

        /* Check timers and inject pending interrupts */
        guest_pit_check_timer();

        /* Nested VMX: while L2 runs, an interrupt for L1 is an
         * external-interrupt exit to L1 if L1 asks for one (else it goes
         * to L2 below, as on hardware). */
        bool l1_irq_later = false;
        if (nvmx_in_l2(vcpu)) {
            if (guest_lapic_irq_check() >= 0 || guest_pic_has_irq())
                l1_irq_later = nvmx_l1_interrupt(vcpu, vmx_linux_take_irq,
                                                 NULL) == NVMX_IRQ_LATER;
        }

        /* An exception queued by the last exit handler (#GP from the MSR,
         * CR or XSETBV checks, a reflected #PF) is in the VM-entry
         * interruption field; do not overwrite it with an interrupt this
         * time round. VM exit clears its valid bit. */
        bool event_pending = l1_irq_later ||
            (vmread(VMCS_ENTRY_INTR_INFO) & VMX_INTR_INFO_VALID) != 0;

        /* Check LAPIC timer — highest priority interrupt source */
        bool injected_this_iter = event_pending;
        bool lapic_waiting = false;
        if (!event_pending) {
            /* A pending timer interrupt stays pending until it is
             * injected (it used to be dropped when the guest had IF=0,
             * and a one-shot timer then never fired again). */
            int lapic_vec = guest_lapic_irq_check();
            if (lapic_vec >= 0) {
                uint64_t rflags = vmread(VMCS_GUEST_RFLAGS);
                uint64_t interruptibility = vmread(VMCS_GUEST_INTERRUPTIBILITY);
                if ((rflags & (1ULL << 9)) && interruptibility == 0) {
                    vmwrite(VMCS_ENTRY_INTR_INFO,
                            VMX_INTR_INFO_INTERRUPT((uint8_t)lapic_vec));
                    injected_count++;
                    injected_this_iter = true;
                    if (injected_count <= 5) {
                        kprintf("[LINUX] Injected LAPIC timer vec=0x%x (count=%llu)\n",
                                lapic_vec, (unsigned long long)injected_count);
                    }
                    /* Clear interrupt-window exiting since we injected */
                    uint32_t proc = (uint32_t)vmread(VMCS_PROC_BASED_CTLS);
                    if (proc & VMX_PROC_INTR_WINDOW_EXITING) {
                        proc &= ~VMX_PROC_INTR_WINDOW_EXITING;
                        vmwrite(VMCS_PROC_BASED_CTLS, proc);
                    }
                    guest_lapic_irq_ack(lapic_vec);
                } else {
                    /* IF=0 or blocked: it stays pending; exit as soon as
                     * the guest can take it */
                    lapic_waiting = true;
                    uint32_t proc = (uint32_t)vmread(VMCS_PROC_BASED_CTLS);
                    if (!(proc & VMX_PROC_INTR_WINDOW_EXITING)) {
                        proc |= VMX_PROC_INTR_WINDOW_EXITING;
                        vmwrite(VMCS_PROC_BASED_CTLS, proc);
                    }
                }
            }
        }

        /* Check PIC interrupts (if LAPIC timer didn't inject) */
        if (!injected_this_iter && guest_pic_has_irq()) {
            uint64_t rflags = vmread(VMCS_GUEST_RFLAGS);
            uint64_t interruptibility = vmread(VMCS_GUEST_INTERRUPTIBILITY);
            if ((rflags & (1ULL << 9)) && interruptibility == 0) {
                int vec = guest_pic_get_vector();
                if (vec >= 0) {
                    vmwrite(VMCS_ENTRY_INTR_INFO,
                            VMX_INTR_INFO_INTERRUPT((uint8_t)vec));
                    injected_count++;
                    if (injected_count <= 5) {
                        kprintf("[LINUX] Injected PIC vec=0x%x (count=%llu)\n",
                                vec, (unsigned long long)injected_count);
                    }
                }
                /* Clear interrupt-window exiting since we injected */
                uint32_t proc = (uint32_t)vmread(VMCS_PROC_BASED_CTLS);
                if (proc & VMX_PROC_INTR_WINDOW_EXITING) {
                    proc &= ~VMX_PROC_INTR_WINDOW_EXITING;
                    vmwrite(VMCS_PROC_BASED_CTLS, proc);
                }
            } else {
                /* IF=0 or interruptibility set — request interrupt window exit */
                uint32_t proc = (uint32_t)vmread(VMCS_PROC_BASED_CTLS);
                if (!(proc & VMX_PROC_INTR_WINDOW_EXITING)) {
                    proc |= VMX_PROC_INTR_WINDOW_EXITING;
                    vmwrite(VMCS_PROC_BASED_CTLS, proc);
                }
            }
        } else if (!injected_this_iter && !lapic_waiting) {
            /* No pending IRQ or timer — ensure interrupt window exiting is off */
            uint32_t proc = (uint32_t)vmread(VMCS_PROC_BASED_CTLS);
            if (proc & VMX_PROC_INTR_WINDOW_EXITING) {
                proc &= ~VMX_PROC_INTR_WINDOW_EXITING;
                vmwrite(VMCS_PROC_BASED_CTLS, proc);
            }
        }

        /* Sync guest SYSCALL MSR values into VM-entry MSR-load area.
         * The CPU will load these into the physical MSRs on VM entry. */
        g_vmentry_msr_load[0].value = vcpu->msr_star;
        g_vmentry_msr_load[1].value = vcpu->msr_lstar;
        g_vmentry_msr_load[2].value = vcpu->msr_cstar;
        g_vmentry_msr_load[3].value = vcpu->msr_sfmask;
        g_vmentry_msr_load[4].value = vcpu->msr_kernel_gs_base;
        g_vmentry_msr_load[VMX_MSR_AREA_TSC_AUX].value = vcpu->msr_tsc_aux;

        if (!vcpu->fpu_area && !(vcpu->fpu_area = guest_fpu_alloc())) {
            kprintf("  no memory for the guest FPU state\n");
            return -1;
        }

        /* Side channels: IBPB on vCPU switch, L1D flush (L1TF) or VERW
         * (MDS) */
        mitigations_on_vmentry(vcpu, true);

        /* The guest's x87/SSE/AVX state and XCR0 (VM entry switches
         * neither). Interrupts stay off from here to the exit, which
         * clears RFLAGS.IF anyway: a handler would run SSE code on the
         * guest's registers. External interrupts still exit the guest. */
        __asm__ volatile("cli" ::: "memory");
        guest_fpu_enter(vcpu->fpu_area, vcpu->xcr0);

        /* VMCS01's, or VMCS02's while a nested guest (L2) runs */
        bool *launched_p = nvmx_launched_flag(vcpu);
        nvmx_prepare_entry(vcpu);

        if (!*launched_p) {
            __asm__ __volatile__ (
                "push %%rbx\n\t"
                "push %%rbp\n\t"
                "push %%r12\n\t"
                "push %%r13\n\t"
                "push %%r14\n\t"
                "push %%r15\n\t"
                /* The guest GPR array pointer first: the compiler may have put
                 * it in RBX, which the HOST_RSP/HOST_RIP writes below use. */
                "mov %[gprs_addr], %%r15\n\t"
                "mov $0x6C14, %%rbx\n\t"
                "mov %%rsp, %%rax\n\t"
                "vmwrite %%rax, %%rbx\n\t"
                "lea 1f(%%rip), %%rax\n\t"
                "mov $0x6C16, %%rbx\n\t"
                "vmwrite %%rax, %%rbx\n\t"
                "mov 0(%%r15), %%rax\n\t"
                "mov 8(%%r15), %%rbx\n\t"
                "mov 16(%%r15), %%rcx\n\t"
                "mov 24(%%r15), %%rdx\n\t"
                "mov 32(%%r15), %%rsi\n\t"
                "mov 40(%%r15), %%rdi\n\t"
                "mov 48(%%r15), %%rbp\n\t"
                "mov 64(%%r15), %%r8\n\t"
                "mov 72(%%r15), %%r9\n\t"
                "mov 80(%%r15), %%r10\n\t"
                "mov 88(%%r15), %%r11\n\t"
                "mov 96(%%r15), %%r12\n\t"
                "mov 104(%%r15), %%r13\n\t"
                "mov 112(%%r15), %%r14\n\t"
                "mov 120(%%r15), %%r15\n\t"
                "vmlaunch\n\t"
                "jmp 3f\n\t"
                "1:\n\t"
                QV_VMEXIT_RETURN_HYGIENE
                "push %%rax\n\t"
                "mov %[gprs_mem], %%rax\n\t"
                "mov %%rbx, 8(%%rax)\n\t"
                "mov %%rcx, 16(%%rax)\n\t"
                "mov %%rdx, 24(%%rax)\n\t"
                "mov %%rsi, 32(%%rax)\n\t"
                "mov %%rdi, 40(%%rax)\n\t"
                "mov %%rbp, 48(%%rax)\n\t"
                "mov %%r8, 64(%%rax)\n\t"
                "mov %%r9, 72(%%rax)\n\t"
                "mov %%r10, 80(%%rax)\n\t"
                "mov %%r11, 88(%%rax)\n\t"
                "mov %%r12, 96(%%rax)\n\t"
                "mov %%r13, 104(%%rax)\n\t"
                "mov %%r14, 112(%%rax)\n\t"
                "mov %%r15, 120(%%rax)\n\t"
                "pop %%rbx\n\t"
                "mov %%rbx, 0(%%rax)\n\t"
                "xor %%eax, %%eax\n\t"
                "jmp 2f\n\t"
                "3:\n\t"
                "mov $-1, %%rax\n\t"
                "2:\n\t"
                "pop %%r15\n\t"
                "pop %%r14\n\t"
                "pop %%r13\n\t"
                "pop %%r12\n\t"
                "pop %%rbp\n\t"
                "pop %%rbx\n\t"
                "mov %%rax, %[result]\n\t"
                : [result] "=&r" (entry_result)
                : [gprs_addr] "r" (gprs),
                  [gprs_mem] "m" (g_current_gprs)
                : "rax", "rcx", "rdx", "rsi", "rdi",
                  "r8", "r9", "r10", "r11", "memory", "cc"
            );
            if (entry_result == 0)
                *launched_p = true;
        } else {
            __asm__ __volatile__ (
                "push %%rbx\n\t"
                "push %%rbp\n\t"
                "push %%r12\n\t"
                "push %%r13\n\t"
                "push %%r14\n\t"
                "push %%r15\n\t"
                /* The guest GPR array pointer first: the compiler may have put
                 * it in RBX, which the HOST_RSP/HOST_RIP writes below use. */
                "mov %[gprs_addr], %%r15\n\t"
                "mov $0x6C14, %%rbx\n\t"
                "mov %%rsp, %%rax\n\t"
                "vmwrite %%rax, %%rbx\n\t"
                "lea 1f(%%rip), %%rax\n\t"
                "mov $0x6C16, %%rbx\n\t"
                "vmwrite %%rax, %%rbx\n\t"
                "mov 0(%%r15), %%rax\n\t"
                "mov 8(%%r15), %%rbx\n\t"
                "mov 16(%%r15), %%rcx\n\t"
                "mov 24(%%r15), %%rdx\n\t"
                "mov 32(%%r15), %%rsi\n\t"
                "mov 40(%%r15), %%rdi\n\t"
                "mov 48(%%r15), %%rbp\n\t"
                "mov 64(%%r15), %%r8\n\t"
                "mov 72(%%r15), %%r9\n\t"
                "mov 80(%%r15), %%r10\n\t"
                "mov 88(%%r15), %%r11\n\t"
                "mov 96(%%r15), %%r12\n\t"
                "mov 104(%%r15), %%r13\n\t"
                "mov 112(%%r15), %%r14\n\t"
                "mov 120(%%r15), %%r15\n\t"
                "vmresume\n\t"
                "jmp 3f\n\t"
                "1:\n\t"
                QV_VMEXIT_RETURN_HYGIENE
                "push %%rax\n\t"
                "mov %[gprs_mem], %%rax\n\t"
                "mov %%rbx, 8(%%rax)\n\t"
                "mov %%rcx, 16(%%rax)\n\t"
                "mov %%rdx, 24(%%rax)\n\t"
                "mov %%rsi, 32(%%rax)\n\t"
                "mov %%rdi, 40(%%rax)\n\t"
                "mov %%rbp, 48(%%rax)\n\t"
                "mov %%r8, 64(%%rax)\n\t"
                "mov %%r9, 72(%%rax)\n\t"
                "mov %%r10, 80(%%rax)\n\t"
                "mov %%r11, 88(%%rax)\n\t"
                "mov %%r12, 96(%%rax)\n\t"
                "mov %%r13, 104(%%rax)\n\t"
                "mov %%r14, 112(%%rax)\n\t"
                "mov %%r15, 120(%%rax)\n\t"
                "pop %%rbx\n\t"
                "mov %%rbx, 0(%%rax)\n\t"
                "xor %%eax, %%eax\n\t"
                "jmp 2f\n\t"
                "3:\n\t"
                "mov $-1, %%rax\n\t"
                "2:\n\t"
                "pop %%r15\n\t"
                "pop %%r14\n\t"
                "pop %%r13\n\t"
                "pop %%r12\n\t"
                "pop %%rbp\n\t"
                "pop %%rbx\n\t"
                "mov %%rax, %[result]\n\t"
                : [result] "=&r" (entry_result)
                : [gprs_addr] "r" (gprs),
                  [gprs_mem] "m" (g_current_gprs)
                : "rax", "rcx", "rdx", "rsi", "rdi",
                  "r8", "r9", "r10", "r11", "memory", "cc"
            );
        }

        /* First thing after the exit (or failed entry): save the guest's
         * FPU state and reset the registers, then the host SPEC_CTRL */
        guest_fpu_exit(vcpu->fpu_area);
        mitigations_on_vmexit();

        /* Read back guest MSR values from VM-exit MSR-store area */
        vcpu->msr_star           = g_vmexit_msr_store[0].value;
        vcpu->msr_lstar          = g_vmexit_msr_store[1].value;
        vcpu->msr_cstar          = g_vmexit_msr_store[2].value;
        vcpu->msr_sfmask         = g_vmexit_msr_store[3].value;
        vcpu->msr_kernel_gs_base = g_vmexit_msr_store[4].value;
        if (g_vmx_msr_area_used > VMX_MSR_AREA_TSC_AUX)
            vcpu->msr_tsc_aux = g_vmexit_msr_store[VMX_MSR_AREA_TSC_AUX].value;

        if (entry_result < 0 && nvmx_in_l2(vcpu)) {
            /* Entering L2 failed: L1's VMLAUNCH/VMRESUME fails */
            nvmx_entry_failed(vcpu);
            exit_nr++;
            continue;
        }
        if (entry_result < 0) {
            uint64_t err = vmread(0x4400);
            uint32_t exit_reason = (uint32_t)vmread(VMCS_EXIT_REASON);
            kprintf("[LINUX] VM entry FAILED! Error=%llu reason=0x%x RIP=0x%llx\n",
                    (unsigned long long)err, exit_reason,
                    (unsigned long long)vmread(VMCS_GUEST_RIP));
            kprintf("[LINUX] CR0=0x%llx CR3=0x%llx CR4=0x%llx EFER=0x%llx\n",
                    (unsigned long long)vmread(VMCS_GUEST_CR0),
                    (unsigned long long)vmread(VMCS_GUEST_CR3),
                    (unsigned long long)vmread(VMCS_GUEST_CR4),
                    (unsigned long long)vmread(VMCS_GUEST_EFER));
            kprintf("[LINUX] CS sel=0x%x ar=0x%x base=0x%llx lim=0x%x\n",
                    (uint32_t)vmread(VMCS_GUEST_CS_SELECTOR),
                    (uint32_t)vmread(VMCS_GUEST_CS_ACCESS_RIGHTS),
                    (unsigned long long)vmread(VMCS_GUEST_CS_BASE),
                    (uint32_t)vmread(VMCS_GUEST_CS_LIMIT));
            kprintf("[LINUX] SS sel=0x%x ar=0x%x TR sel=0x%x ar=0x%x\n",
                    (uint32_t)vmread(VMCS_GUEST_SS_SELECTOR),
                    (uint32_t)vmread(VMCS_GUEST_SS_ACCESS_RIGHTS),
                    (uint32_t)vmread(VMCS_GUEST_TR_SELECTOR),
                    (uint32_t)vmread(VMCS_GUEST_TR_ACCESS_RIGHTS));
            kprintf("[LINUX] GDTR base=0x%llx lim=0x%x IDTR base=0x%llx\n",
                    (unsigned long long)vmread(VMCS_GUEST_GDTR_BASE),
                    (uint32_t)vmread(VMCS_GUEST_GDTR_LIMIT),
                    (unsigned long long)vmread(VMCS_GUEST_IDTR_BASE));
            kprintf("[LINUX] CR0_SHADOW=0x%llx CR0_MASK=0x%llx\n",
                    (unsigned long long)vmread(VMCS_CR0_READ_SHADOW),
                    (unsigned long long)vmread(VMCS_CR0_GUEST_HOST_MASK));
            kprintf("[LINUX] Activity=%llu Interruptibility=%llu\n",
                    (unsigned long long)vmread(VMCS_GUEST_ACTIVITY_STATE),
                    (unsigned long long)vmread(VMCS_GUEST_INTERRUPTIBILITY));
            kprintf("[LINUX] Exit qual=0x%llx\n",
                    (unsigned long long)vmread(VMCS_EXIT_QUALIFICATION));
            result = -1;
            break;
        }

        vcpu->last_exit_reason = (uint32_t)vmread(VMCS_EXIT_REASON);
        vcpu->last_exit_qual = vmread(VMCS_EXIT_QUALIFICATION);
        exit_nr++;
        { uint32_t r = vcpu->last_exit_reason & 0x3F;
          exit_hist[r]++; }

        /* Log first 30 exits for debugging */
        if (exit_nr <= 30) {
            uint32_t reason = vcpu->last_exit_reason & 0xFFFF;
            if (reason == 0) {
                uint64_t intr = vmread(VMCS_EXIT_INTR_INFO);
                kprintf("[LINUX] Exit #%llu EXCEPTION vec=%u RIP=0x%llx "
                        "info=0x%llx qual=0x%llx\n",
                        (unsigned long long)exit_nr,
                        (uint32_t)(intr & 0xFF),
                        (unsigned long long)vmread(VMCS_GUEST_RIP),
                        (unsigned long long)intr,
                        (unsigned long long)vcpu->last_exit_qual);
            } else {
                kprintf("[LINUX] Exit #%llu reason=%u RIP=0x%llx qual=0x%llx\n",
                        (unsigned long long)exit_nr,
                        reason,
                        (unsigned long long)vmread(VMCS_GUEST_RIP),
                        (unsigned long long)vcpu->last_exit_qual);
            }
        } else if (exit_nr % 100000 == 0) {
            uint32_t reason = vcpu->last_exit_reason & 0xFFFF;
            uint64_t rflags = vmread(VMCS_GUEST_RFLAGS);
            kprintf("[LINUX] %llu exits r=%u RIP=0x%llx IF=%d "
                    "PIT_reload=%u PIC_imr=0x%02x irr=0x%02x isr=0x%02x vec_off=0x%02x "
                    "injected=%llu\n",
                    (unsigned long long)exit_nr, reason,
                    (unsigned long long)vmread(VMCS_GUEST_RIP),
                    !!(rflags & (1ULL << 9)),
                    guest_pit_get_reload(),
                    guest_pic_get_master_imr(),
                    guest_pic_get_master_irr(),
                    guest_pic_get_master_isr(),
                    guest_pic_get_master_offset(),
                    (unsigned long long)injected_count);
        }

        /* (ZSTD relocation diagnostics removed — use vmlinux direct boot) */

        /* Stop after 500 consecutive HLTs (indicates guest error loop) */
        {
            static uint64_t hlt_streak = 0;
            if ((vcpu->last_exit_reason & 0xFFFF) == VMX_EXIT_HLT)
                hlt_streak++;
            else
                hlt_streak = 0;
            if (hlt_streak > 500) {
                kprintf("[LINUX] Guest in HLT loop (500+ consecutive HLTs)\n");
                result = -1;
                break;
            }
        }

        result = vmx_linux_handle_exit(vcpu);
    } while (result == 0 && exit_nr < max_exits);

    kprintf("\n[LINUX] Guest exited: result=%d, exits=%llu, "
            "last_reason=0x%x, RIP=0x%llx\n",
            result,
            (unsigned long long)exit_nr,
            vcpu->last_exit_reason & 0xFFFF,
            (unsigned long long)vmread(VMCS_GUEST_RIP));

    /* Print exit type histogram */
    kprintf("[LINUX] Exit histogram:");
    for (int i = 0; i < 64; i++) {
        if (exit_hist[i] > 0)
            kprintf(" r%d=%llu", i, (unsigned long long)exit_hist[i]);
    }
    kprintf("\n");

    /* (Post-exit ZSTD diagnostics removed — use vmlinux direct boot) */

    /* Dump complete guest serial output */
    {
        int cap_len = 0;
        const char *cap = guest_uart_get_capture(&cap_len);
        kprintf("\n[LINUX] === Guest Serial Output (%d chars) ===\n", cap_len);
        if (cap_len > 0)
            kprintf("%s", cap);
        kprintf("\n[LINUX] === End Guest Serial Output ===\n");
    }

    /* Guest is gone: stop the device backends from touching its RAM. */
    guest_mem_window_release((uint64_t)(uintptr_t)guest_mem);

    vmx_vcpu_destroy(vcpu);
    return result;
}
