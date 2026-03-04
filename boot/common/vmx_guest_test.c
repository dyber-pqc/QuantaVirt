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
 *
 * Guest code runs in real mode with unrestricted guest + EPT.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/vmx.h>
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
static int vmx_handle_ept_mmio(vmx_vcpu_t *vcpu, uint64_t gpa)
{
    uint64_t rip = vmread(VMCS_GUEST_RIP);
    const uint8_t *insn = (const uint8_t *)(uintptr_t)rip;

    /* Determine CPU mode from CS access rights */
    int mode = INSN_MODE_16;
    uint64_t cs_ar = vmread(VMCS_GUEST_CS_ACCESS_RIGHTS);
    if (cs_ar & (1 << 13))        /* L bit — 64-bit */
        mode = INSN_MODE_64;
    else if (cs_ar & (1 << 14))   /* D/B bit — 32-bit */
        mode = INSN_MODE_32;

    insn_mmio_decode_t decode;
    if (insn_decode_mmio(insn, 15, mode, &decode) != 0 || !decode.valid) {
        kprintf("  [MMIO] Failed to decode instruction at RIP=0x%llx\n",
                (unsigned long long)rip);
        return VMX_TEST_ERROR;
    }

    kprintf("  [MMIO] %s size=%d reg=%d at GPA=0x%llx (insn_len=%d)\n",
            decode.is_write ? "WRITE" : "READ",
            decode.access_size, decode.reg_index,
            (unsigned long long)gpa, decode.insn_len);

    if (decode.is_write) {
        uint64_t val = 0;
        if (decode.reg_index >= 0) {
            uint64_t *reg = vmx_get_reg(vcpu, decode.reg_index);
            if (reg) {
                uint64_t mask = (decode.access_size < 8)
                    ? ((1ULL << (decode.access_size * 8)) - 1) : ~0ULL;
                val = *reg & mask;
            }
        }
        mmio_write(NULL, gpa, val, decode.access_size);
    } else {
        uint64_t val = mmio_read(NULL, gpa, decode.access_size);

        if (decode.sign_extend && decode.access_size < 8) {
            int shift = 64 - (decode.access_size * 8);
            val = (uint64_t)((int64_t)(val << shift) >> shift);
        }

        uint64_t *reg = vmx_get_reg(vcpu, decode.reg_index);
        if (reg) {
            int write_size = decode.extend_size ? decode.extend_size : decode.access_size;
            if (write_size >= 4) {
                *reg = val & ((write_size >= 8) ? ~0ULL : 0xFFFFFFFFULL);
            } else {
                uint64_t mask = (1ULL << (write_size * 8)) - 1;
                *reg = (*reg & ~mask) | (val & mask);
            }
        }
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

/**
 * Handle a single VMX exit for test guests
 */
static int vmx_test_handle_exit(vmx_vcpu_t *vcpu)
{
    uint32_t reason = vcpu->last_exit_reason & 0xFFFF;

    g_vmx_stats.total_exits++;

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

        kprintf("  [EXIT] CPUID leaf=0x%x subleaf=0x%x",
                leaf, subleaf);

        cpuid_regs_t regs;
        cpuid(leaf, subleaf, &regs);

        vcpu->rax = regs.eax;
        vcpu->rbx = regs.ebx;
        vcpu->rcx = regs.ecx;
        vcpu->rdx = regs.edx;

        kprintf(" -> EAX=0x%x\n", regs.eax);

        vmx_skip_instruction();
        return VMX_TEST_CONTINUE;
    }

    case VMX_EXIT_VMCALL:
        g_vmx_stats.vmcall_exits++;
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

        if (is_out) {
            kprintf("  [EXIT] OUT port=0x%x size=%u\n", port, size);
            uint64_t mask = (size < 4) ? ((1ULL << (size * 8)) - 1) : 0xFFFFFFFF;
            uint32_t value = (uint32_t)(vcpu->rax & mask);
            pio_write(NULL, port, value, size);
        } else {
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
        vmx_skip_instruction();
        return VMX_TEST_CONTINUE;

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
static int vmx_run_guest(vmx_vcpu_t *vcpu, const uint8_t *code,
                          size_t code_size, int max_exits)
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

    /* Copy guest code to physical 0x7C00 */
    memcpy((void *)GUEST_CODE_ADDR, code, code_size);

    /* Set guest entry point */
    vmwrite(VMCS_GUEST_RIP, GUEST_CODE_ADDR);
    vmwrite(VMCS_GUEST_RSP, GUEST_STACK_ADDR);

    kprintf("\n--- Starting Guest Execution ---\n");
    kprintf("Initial RIP: 0x%x, RSP: 0x%x\n", GUEST_CODE_ADDR, GUEST_STACK_ADDR);

    /* Set up gprs pointer in static variable for use after VM exit */
    uint64_t *gprs = (uint64_t *)&vcpu->rax;
    g_current_gprs = gprs;

    while (exit_count < max_exits) {
        long entry_result;

        if (!vcpu->launched) {
            __asm__ __volatile__ (
                /* Save callee-saved regs */
                "push %%rbx\n\t"
                "push %%rbp\n\t"
                "push %%r12\n\t"
                "push %%r13\n\t"
                "push %%r14\n\t"
                "push %%r15\n\t"

                /* Set HOST_RSP to current RSP */
                "mov $0x6C14, %%rbx\n\t"
                "mov %%rsp, %%rax\n\t"
                "vmwrite %%rax, %%rbx\n\t"

                /* Set HOST_RIP to vmexit_return label */
                "lea 1f(%%rip), %%rax\n\t"
                "mov $0x6C16, %%rbx\n\t"
                "vmwrite %%rax, %%rbx\n\t"

                /* Load guest GPRs from gprs array */
                "mov %[gprs_addr], %%r15\n\t"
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
                vcpu->launched = true;
        } else {
            __asm__ __volatile__ (
                "push %%rbx\n\t"
                "push %%rbp\n\t"
                "push %%r12\n\t"
                "push %%r13\n\t"
                "push %%r14\n\t"
                "push %%r15\n\t"

                /* Set HOST_RSP */
                "mov $0x6C14, %%rbx\n\t"
                "mov %%rsp, %%rax\n\t"
                "vmwrite %%rax, %%rbx\n\t"

                /* Set HOST_RIP */
                "lea 1f(%%rip), %%rax\n\t"
                "mov $0x6C16, %%rbx\n\t"
                "vmwrite %%rax, %%rbx\n\t"

                /* Load guest GPRs */
                "mov %[gprs_addr], %%r15\n\t"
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

        if (entry_result < 0) {
            uint64_t err = vmread(0x4400); /* VM_INSTRUCTION_ERROR */
            kprintf("  VM entry FAILED! Error %llu\n",
                    (unsigned long long)err);
            return VMX_TEST_ERROR;
        }

        /* Read exit info — VMCS is still current after VM exit */
        vcpu->last_exit_reason = (uint32_t)vmread(VMCS_EXIT_REASON);
        vcpu->last_exit_qual = vmread(VMCS_EXIT_QUALIFICATION);
        exit_count++;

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

    bool passed = (result == VMX_TEST_HALT);
    kprintf("Test 7 %s: MMIO decode guest %s\n",
            passed ? "PASSED" : "FAILED",
            passed ? "completed" : "failed");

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

    /* Run individual tests */
    if (vmx_test_hlt() != 0) failures++;
    if (vmx_test_cpuid() != 0) failures++;
    if (vmx_test_vmcall() != 0) failures++;
    if (vmx_test_io() != 0) failures++;
    if (vmx_test_loop() != 0) failures++;
    if (vmx_test_pci_discovery() != 0) failures++;
    if (vmx_test_mmio_decode() != 0) failures++;
    if (vmx_test_irq_injection() != 0) failures++;
    if (vmx_test_virtio_init() != 0) failures++;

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
