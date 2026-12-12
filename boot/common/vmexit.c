/* ===========================================================================
 * QuantaVirt Hypervisor - VM Exit Handling Implementation
 * File: boot/common/vmexit.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Implements VM exit handling for AMD SVM.
 * 
 * Each exit code has a dedicated handler that processes the exit condition
 * and either resumes the guest or signals a stop condition.
 * ===========================================================================
 */

#include <boot/vmexit.h>
#include <boot/svm.h>
#include <boot/npt.h>
#include <boot/print.h>
#include <boot/cpu.h>
#include <boot/types.h>
#include <boot/memory.h>
#include <boot/insn_decode.h>
#include <boot/guest_pt_walk.h>
#include <boot/device_init.h>
#include <boot/guest_smp.h>
#include <boot/guest_cpu_policy.h>
#include <boot/svm_nested.h>

/* PIO dispatch (devices/common/pio.c) */
extern uint32_t pio_read(void *pio, uint16_t port, int size);
extern void pio_write(void *pio, uint16_t port, uint32_t val, int size);

/* MMIO dispatch (devices/common/mmio.c) */
extern uint64_t mmio_read(void *mmio, uint64_t addr, int size);
extern void mmio_write(void *mmio, uint64_t addr, uint64_t val, int size);
extern int mmio_find_region(void *mmio, uint64_t addr);

/* Guest device interfaces (boot/common/guest_*.c) */
extern void guest_pit_check_timer(void);
extern bool guest_pic_has_irq(void);
extern int  guest_pic_get_vector(void);
extern void guest_uart_rx_poll(void);
extern void debug_monitor_poll(svm_vcpu_t *vcpu);

/* ===========================================================================
 * Static Data
 * ===========================================================================
 */

/* LAPIC ICR high dword (saved for INIT/SIPI delivery) */
static uint32_t g_lapic_icr_hi;

/* Exit statistics */
static vmexit_stats_t exit_stats = {0};

/* Global SVM state reference */
extern const svm_state_t *svm_get_state(void);

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Advance guest RIP past the current instruction
 */
void vmexit_advance_rip(svm_vcpu_t *vcpu, uint32_t default_length)
{
    vmcb_t *vmcb = vcpu->vmcb;
    const svm_state_t *state = svm_get_state();
    
    if (state->has_nrip && vmcb->control.nrip != 0) {
        /* Use hardware-provided next RIP */
        vmcb->state.rip = vmcb->control.nrip;
    } else {
        /* Fall back to provided length */
        vmcb->state.rip += default_length;
    }
}

/* LAPIC timer state used before its definitions below. */
static bool lapic_timer_due(const svm_vcpu_t *vcpu);

/**
 * An interrupt is waiting for L1 (PIC, or the LAPIC timer has expired).
 * Nothing is injected or consumed: nested SVM uses it to give L1 its
 * #VMEXIT(INTR) while L2 runs.
 */
bool vmexit_l1_irq_pending(const svm_vcpu_t *vcpu)
{
    return guest_pic_has_irq() || lapic_timer_due(vcpu);
}

/**
 * Check if guest is interruptible
 */
bool vmexit_guest_interruptible(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    
    /* Check RFLAGS.IF */
    if (!(vmcb->state.rflags & RFLAGS_IF)) {
        return false;
    }
    
    /* Check interrupt shadow */
    if (vmcb->control.interrupt_shadow) {
        return false;
    }
    
    return true;
}

/* ===========================================================================
 * LAPIC Timer Emulation
 * ===========================================================================
 */

/* LAPIC register offsets (from LAPIC base 0xFEE00000) */
#define LAPIC_ID_REG        0x020
#define LAPIC_VERSION_REG   0x030
#define LAPIC_TPR_REG       0x080
#define LAPIC_EOI_REG       0x0B0
#define LAPIC_SVR_REG       0x0F0
#define LAPIC_ESR_REG       0x280
#define LAPIC_ICR_LO_REG    0x300
#define LAPIC_ICR_HI_REG    0x310
#define LAPIC_LVT_TIMER_REG 0x320
#define LAPIC_LVT_LINT0_REG 0x350
#define LAPIC_LVT_LINT1_REG 0x360
#define LAPIC_LVT_ERROR_REG 0x370
#define LAPIC_TIMER_ICR_REG 0x380
#define LAPIC_TIMER_CCR_REG 0x390
#define LAPIC_TIMER_DCR_REG 0x3E0

#define LAPIC_BASE_ADDR     0xFEE00000ULL
#define LAPIC_SIZE          0x1000

/* LVT Timer mode bits */
#define LVT_MASKED          (1U << 16)
#define LVT_MODE_PERIODIC   (1U << 17)
#define LVT_VECTOR_MASK     0xFF

/**
 * Get LAPIC timer divisor from divide configuration register
 */
static uint32_t lapic_get_divisor(uint32_t dcr)
{
    /* DCR encodes divisor: bits [3,1:0] map to powers of 2
     * 0b0000=2, 0b0001=4, 0b0010=8, 0b0011=16,
     * 0b1000=32, 0b1001=64, 0b1010=128, 0b1011=1 */
    static const uint32_t divisors[] = {2, 4, 8, 16, 32, 64, 128, 1};
    uint32_t idx = ((dcr >> 1) & 0x4) | (dcr & 0x3);
    return (idx < 8) ? divisors[idx] : 1;
}

/**
 * Arm the LAPIC timer based on initial count and divide config
 */
static void lapic_arm_timer(svm_vcpu_t *vcpu)
{
    if (vcpu->lapic_timer_initial == 0) {
        vcpu->lapic_timer_armed = false;
        return;
    }

    uint32_t divisor = lapic_get_divisor(vcpu->lapic_timer_divide);
    /* Timer counts at bus_freq / divisor.  We approximate bus_freq as
     * TSC frequency (close enough for emulation).  Each tick = divisor TSC cycles. */
    uint64_t tsc_ticks = (uint64_t)vcpu->lapic_timer_initial * divisor;
    vcpu->lapic_timer_deadline = rdtsc() + tsc_ticks;
    vcpu->lapic_timer_armed = true;
}

static bool lapic_timer_due(const svm_vcpu_t *vcpu)
{
    return vcpu->lapic_timer_armed && rdtsc() >= vcpu->lapic_timer_deadline &&
           !(vcpu->lapic_lvt_timer & LVT_MASKED) &&
           (vcpu->lapic_lvt_timer & LVT_VECTOR_MASK) != 0;
}

/**
 * Check if LAPIC timer has fired and inject interrupt if so
 */
static bool lapic_check_timer(svm_vcpu_t *vcpu)
{
    if (!vcpu->lapic_timer_armed)
        return false;

    uint64_t now = rdtsc();
    if (now < vcpu->lapic_timer_deadline)
        return false;

    /* Timer fired */
    uint32_t lvt = vcpu->lapic_lvt_timer;
    if (lvt & LVT_MASKED)
        return false;

    uint8_t vector = (uint8_t)(lvt & LVT_VECTOR_MASK);
    if (vector == 0)
        return false;

    svm_inject_interrupt(vcpu, vector);

    /* Re-arm if periodic mode */
    if (lvt & LVT_MODE_PERIODIC) {
        lapic_arm_timer(vcpu);
    } else {
        vcpu->lapic_timer_armed = false;
    }

    return true;
}

/**
 * Handle LAPIC MMIO read
 */
static uint64_t lapic_mmio_read(svm_vcpu_t *vcpu, uint64_t offset)
{
    switch (offset) {
    case LAPIC_ID_REG:
        return (uint64_t)vcpu->lapic_id << 24;
    case LAPIC_VERSION_REG:
        return 0x00050014;  /* Version 20, max LVT entry 5 */
    case LAPIC_TPR_REG:
        return vcpu->lapic_tpr;
    case LAPIC_SVR_REG:
        return vcpu->lapic_svr;
    case LAPIC_ESR_REG:
        return vcpu->lapic_esr;
    case LAPIC_ICR_LO_REG:
        return 0;  /* ICR reads as 0 (delivery complete) */
    case LAPIC_ICR_HI_REG:
        return 0;
    case LAPIC_LVT_TIMER_REG:
        return vcpu->lapic_lvt_timer;
    case LAPIC_LVT_LINT0_REG:
        return vcpu->lapic_lvt_lint0;
    case LAPIC_LVT_LINT1_REG:
        return vcpu->lapic_lvt_lint1;
    case LAPIC_LVT_ERROR_REG:
        return vcpu->lapic_lvt_error;
    case LAPIC_TIMER_ICR_REG:
        return vcpu->lapic_timer_initial;
    case LAPIC_TIMER_CCR_REG: {
        /* Current count: compute remaining ticks */
        if (!vcpu->lapic_timer_armed || vcpu->lapic_timer_initial == 0)
            return 0;
        uint64_t now = rdtsc();
        if (now >= vcpu->lapic_timer_deadline)
            return 0;
        uint32_t divisor = lapic_get_divisor(vcpu->lapic_timer_divide);
        uint64_t remaining_tsc = vcpu->lapic_timer_deadline - now;
        return (uint32_t)(remaining_tsc / divisor);
    }
    case LAPIC_TIMER_DCR_REG:
        return vcpu->lapic_timer_divide;
    default:
        return 0;
    }
}

/**
 * Handle LAPIC MMIO write
 */
static void lapic_mmio_write(svm_vcpu_t *vcpu, uint64_t offset, uint64_t val)
{
    switch (offset) {
    case LAPIC_TPR_REG:
        vcpu->lapic_tpr = (uint32_t)val;
        break;
    case LAPIC_EOI_REG:
        /* EOI — acknowledge interrupt (no action needed for edge-triggered) */
        break;
    case LAPIC_SVR_REG:
        vcpu->lapic_svr = (uint32_t)val;
        break;
    case LAPIC_ESR_REG:
        /* Write to ESR clears it (write-to-clear behavior) */
        vcpu->lapic_esr = 0;
        break;
    case LAPIC_ICR_LO_REG:
        /* IPI delivery — dispatch INIT/SIPI to SMP subsystem */
        if (guest_smp_num_cpus() > 1)
            guest_smp_handle_icr(vcpu, (uint32_t)val, g_lapic_icr_hi);
        break;
    case LAPIC_ICR_HI_REG:
        /* Save ICR_HI for when ICR_LO is written (contains dest APIC ID) */
        g_lapic_icr_hi = (uint32_t)val;
        break;
    case LAPIC_LVT_TIMER_REG:
        vcpu->lapic_lvt_timer = (uint32_t)val;
        break;
    case LAPIC_LVT_LINT0_REG:
        vcpu->lapic_lvt_lint0 = (uint32_t)val;
        break;
    case LAPIC_LVT_LINT1_REG:
        vcpu->lapic_lvt_lint1 = (uint32_t)val;
        break;
    case LAPIC_LVT_ERROR_REG:
        vcpu->lapic_lvt_error = (uint32_t)val;
        break;
    case LAPIC_TIMER_ICR_REG:
        vcpu->lapic_timer_initial = (uint32_t)val;
        lapic_arm_timer(vcpu);
        break;
    case LAPIC_TIMER_DCR_REG:
        vcpu->lapic_timer_divide = (uint32_t)val;
        /* Re-arm timer if already counting (divisor changed) */
        if (vcpu->lapic_timer_armed)
            lapic_arm_timer(vcpu);
        break;
    default:
        break;
    }
}

/* ===========================================================================
 * Guest Virtual Address Translation (for MMIO decode in long mode)
 * ===========================================================================
 */

/**
 * Fetch up to 15 instruction bytes at the guest's CS:RIP into buf, through
 * the guest's paging and bounded to guest RAM (NPT RAM when nested paging is
 * on, otherwise the published guest RAM window). Returns the byte count.
 */
static int svm_fetch_insn(svm_vcpu_t *vcpu, uint8_t *buf, int len)
{
    vmcb_t *vmcb = vcpu->vmcb;
    guest_ram_flat_t flat;
    guest_ram_t ram = { guest_ram_window_read, NULL };
    if (nsvm_in_l2(vcpu)) {
        /* L2: its addresses go through L1's nested page tables */
        ram.read = nsvm_l2_ram_read;
        ram.ctx = vcpu;
    } else if (vcpu->npt && vcpu->use_npt) {
        flat.host_base = vcpu->npt->guest_memory_base;
        flat.size = vcpu->npt->guest_memory_size;
        ram.read = guest_ram_flat_read;
        ram.ctx = &flat;
    }

    bool lma = (vmcb->state.efer & BIT(10)) != 0;      /* EFER.LMA */
    bool cs_l = (vmcb->state.cs.attrib & (1 << 9)) != 0;
    int paging = guest_paging_mode(vmcb->state.cr0, vmcb->state.cr4, lma);
    uint64_t la = vmcb->state.rip;
    if (!(lma && cs_l))
        la = (vmcb->state.cs.base + vmcb->state.rip) & 0xFFFFFFFFULL;
    return guest_fetch(&ram, paging, vmcb->state.cr3, la, buf, len);
}

/* ===========================================================================
 * Individual Exit Handlers
 * ===========================================================================
 */

/**
 * Handle HLT instruction exit
 */
vmexit_result_t handle_exit_hlt(svm_vcpu_t *vcpu)
{
    exit_stats.hlt_exits++;

    /* Advance past HLT instruction (1 byte) */
    vmexit_advance_rip(vcpu, 1);

    /* If an interrupt injection is pending, resume the guest immediately.
     * The event_inj field will cause the processor to deliver the interrupt
     * on the next VMRUN before executing the instruction at RIP. */
    if (vcpu->pending_event) {
        vcpu->pending_event = false;
        return VMEXIT_CONTINUE;
    }

    /* For Linux guests, HLT waits for the next interrupt (not a stop).
     * Check LAPIC timer, PIT timer and PIC to see if we should resume. */
    if (vcpu->linux_guest) {
        /* SMP: AP halting yields to the scheduler */
        if (guest_smp_num_cpus() > 1 && !guest_smp_is_bsp(vcpu))
            return VMEXIT_HALT;

        /* Poll host serial for input to guest UART */
        guest_uart_rx_poll();

        /* Poll COM2 for debug monitor commands */
        debug_monitor_poll(vcpu);

        /* Check LAPIC timer first (Linux uses this after early boot) */
        if (lapic_check_timer(vcpu))
            return VMEXIT_CONTINUE;

        guest_pit_check_timer();
        if (guest_pic_has_irq()) {
            int vec = guest_pic_get_vector();
            if (vec >= 0) {
                svm_inject_interrupt(vcpu, (uint8_t)vec);
                return VMEXIT_CONTINUE;
            }
        }

        /* SMP: BSP halting yields if APs are runnable */
        if (guest_smp_num_cpus() > 1 && guest_smp_get_runnable_ap())
            return VMEXIT_HALT;

        /* No interrupt ready — continue with VMRUN, the timer checks at
         * the top of svm_handle_exit will inject when a timer fires. */
        return VMEXIT_CONTINUE;
    }

    return VMEXIT_HALT;
}

/**
 * Handle CPUID instruction exit
 */
/* Set while a benchmark guest runs, to keep per-exit logging out of the
 * measurement. */
bool g_vmexit_quiet = false;

vmexit_result_t handle_exit_cpuid(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    exit_stats.cpuid_exits++;
    
    /* Get leaf and subleaf from guest registers */
    uint32_t leaf = (uint32_t)vmcb->state.rax;
    uint32_t subleaf = (uint32_t)vcpu->rcx;
    
    /* Execute real CPUID and return results */
    cpuid_regs_t regs;
    cpuid(leaf, subleaf, &regs);
    
    /* Modify certain leaves for virtualization */
    switch (leaf) {
        case 0x00000001:
            /* Feature flags - indicate we're running under a hypervisor */
            regs.ecx |= (1 << 31);  /* Hypervisor present bit */
            if (vcpu->linux_guest) {
                /* Hide x2APIC — force xAPIC MMIO mode */
                regs.ecx &= ~(1 << 21);
                /* Hide TSC-Deadline timer — force periodic LAPIC timer */
                regs.ecx &= ~(1 << 24);
                /* Hide PCID (requires CR4.PCIDE handling) */
                regs.ecx &= ~(1 << 17);
            }
            break;

        case 0x00000007:
            if (vcpu->linux_guest) {
                /* Hide SGX (not emulated) */
                regs.ebx &= ~(1 << 2);
                /* Hide INVPCID (requires emulation) */
                regs.ebx &= ~(1 << 10);
                /* Features whose MSRs/state are not virtualized (their
                 * MSRs are not in the guest MSR allow-list): CET shadow
                 * stack / IBT, IBRS/IBPB, STIBP, L1D_FLUSH,
                 * ARCH_CAPABILITIES, CORE_CAPABILITIES, SSBD. */
                regs.ecx &= ~(1U << 7);
                regs.edx &= ~((1U << 20) | (1U << 26) | (1U << 27) |
                              (1U << 28) | (1U << 29) | (1U << 30) |
                              (1U << 31));
            }
            break;

        case 0x80000008:
            if (vcpu->linux_guest) {
                /* AMD speculation controls (IBPB, IBRS, STIBP, SSBD,
                 * VIRT_SSBD): SPEC_CTRL/PRED_CMD are not virtualized */
                regs.ebx &= ~((1U << 12) | (1U << 14) | (1U << 15) |
                              (1U << 24) | (1U << 25));
            }
            break;

        case 0x40000000:
            /* Hypervisor identification leaf */
            /* Return "QuantaVirt" signature */
            regs.eax = 0x40000001;  /* Max hypervisor leaf */
            regs.ebx = 0x746E6175;  /* "uant" */
            regs.ecx = 0x72695661;  /* "aVir" */
            regs.edx = 0x00000074;  /* "t\0\0\0" */
            break;

        case 0x40000001:
            /* Hypervisor version */
            regs.eax = 0x00010000;  /* Version 1.0 */
            regs.ebx = 0;           /* Features */
            regs.ecx = 0;           /* Reserved */
            regs.edx = 0;           /* Reserved */
            break;

        case 0x80000001:
        case 0x8000000A:
            /* SVM: offered only with nested SVM on for this vCPU
             * (nested_svm), then with the features of
             * nsvm_caps_build(); otherwise hidden and leaf 8000000Ah
             * reads 0. SKINIT is never offered. */
            nsvm_cpuid(vcpu, leaf, &regs);
            if (vcpu->linux_guest && nsvm_enabled(vcpu)) {
                /* For CI: what the Linux guest was told, once per leaf.
                 * (Linux reads both leaves at boot whether or not SVM
                 * is reported; nothing it does at boot uses SVM.) */
                static bool logged_1, logged_a;
                if (leaf == 0x80000001 && !logged_1) {
                    logged_1 = true;
                    kprintf("[LINUX] guest read CPUID 80000001h: SVM %s "
                            "(ECX 0x%x)\n", (regs.ecx & (1u << 2)) ?
                            "reported" : "not reported", regs.ecx);
                } else if (leaf == 0x8000000A && !logged_a) {
                    logged_a = true;
                    kprintf("[LINUX] guest read CPUID 8000000Ah: SVM revision %u, "
                            "%u ASIDs, features 0x%x\n",
                            regs.eax & 0xFF, regs.ebx, regs.edx);
                }
            }
            break;

        case 0x8000001F:
            /* SME/SEV: not offered. Hiding the leaf also keeps Linux from
             * reading SEV_STATUS/SYSCFG with unchecked RDMSRs early in boot
             * (those MSRs are not in the guest MSR allow-list). */
            regs.eax = regs.ebx = regs.ecx = regs.edx = 0;
            break;

        case 0x0000000D:
            if (vcpu->linux_guest && subleaf == 0) {
                /* Report only x87 + SSE (no AVX) to avoid XSAVE confusion */
                regs.eax = 0x3;  /* x87 + SSE */
                regs.ebx = 512 + 64;  /* XSAVE area size */
                regs.ecx = 512 + 64;
            }
            if (vcpu->linux_guest && subleaf == 1) {
                /* XSAVES/XRSTORS need IA32_XSS, which is not virtualized */
                regs.eax &= ~(1U << 3);
            }
            break;
    }

    /* Store results back to guest */
    vmcb->state.rax = regs.eax;
    vcpu->rbx = regs.ebx;
    vcpu->rcx = regs.ecx;
    vcpu->rdx = regs.edx;

    /* Advance past CPUID instruction (2 bytes: 0F A2) */
    vmexit_advance_rip(vcpu, 2);

    if (!vcpu->linux_guest && !g_vmexit_quiet) {
        kprintf("  [EXIT] CPUID leaf=0x%x subleaf=0x%x -> EAX=0x%x\n",
                leaf, subleaf, regs.eax);
    }

    return VMEXIT_CONTINUE;
}

/**
 * Decode I/O instruction length from guest memory.
 *
 * When NRIP_SAVE is not available (e.g., QEMU emulated SVM),
 * exit_info_2 is undefined, so we must decode the instruction
 * at guest RIP to determine the correct length to advance.
 *
 * Handles: IN/OUT with immediate port (E4-E7, 2+ bytes),
 *          IN/OUT with DX port (EC-EF, 1+ bytes),
 *          INS/OUTS string I/O (6C-6F, 1+ bytes),
 *          and 0x66/0x67/REP/segment prefixes.
 */
static uint32_t decode_io_insn_len(svm_vcpu_t *vcpu)
{
    uint8_t insn[15];
    int avail = svm_fetch_insn(vcpu, insn, (int)sizeof(insn));
    uint32_t len = 0;

    if (avail < 1)
        return 1;
    for (int i = avail; i < (int)sizeof(insn); i++)
        insn[i] = 0x90;    /* never read past what was fetched */

    /* Skip instruction prefixes */
    for (;;) {
        uint8_t b = insn[len];
        if (b == 0x66 || b == 0x67 ||       /* operand/address size */
            b == 0xF3 || b == 0xF2 ||       /* REP/REPNE */
            b == 0xF0 ||                     /* LOCK */
            b == 0x26 || b == 0x2E ||       /* ES/CS segment */
            b == 0x36 || b == 0x3E ||       /* SS/DS segment */
            b == 0x64 || b == 0x65) {       /* FS/GS segment */
            len++;
            if (len >= 15) return 1;        /* safety limit */
        } else {
            break;
        }
    }

    /* Opcode byte */
    uint8_t opcode = insn[len++];

    switch (opcode) {
    case 0xE4: case 0xE5:  /* IN AL/AX/EAX, imm8 */
    case 0xE6: case 0xE7:  /* OUT imm8, AL/AX/EAX */
        len++;             /* immediate port byte */
        break;
    case 0xEC: case 0xED:  /* IN AL/AX/EAX, DX */
    case 0xEE: case 0xEF:  /* OUT DX, AL/AX/EAX */
    case 0x6C: case 0x6D:  /* INSB/INSW/INSD */
    case 0x6E: case 0x6F:  /* OUTSB/OUTSW/OUTSD */
        break;             /* no immediate */
    default:
        break;
    }

    return len;
}

/**
 * Handle I/O instruction exit
 */
vmexit_result_t handle_exit_ioio(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    exit_stats.ioio_exits++;

    /* Parse EXITINFO1 for I/O details */
    uint64_t exitinfo1 = vmcb->control.exit_info_1;

    bool is_in     = (exitinfo1 & SVM_IOIO_TYPE_IN) != 0;
    bool is_string = (exitinfo1 & SVM_IOIO_STR) != 0;
    bool is_rep    = (exitinfo1 & SVM_IOIO_REP) != 0;

    uint8_t size = 1;  /* Default to byte */
    if (exitinfo1 & SVM_IOIO_SIZE_16) size = 2;
    if (exitinfo1 & SVM_IOIO_SIZE_32) size = 4;

    uint16_t port = (uint16_t)((exitinfo1 >> 16) & 0xFFFF);

    if (!vcpu->linux_guest && !g_vmexit_quiet) {
        kprintf("  [EXIT] %s port=0x%x size=%d%s%s\n",
                is_in ? "IN" : "OUT",
                port, size,
                is_string ? " [STR]" : "",
                is_rep ? " [REP]" : "");
    }

    /* Route I/O through PIO dispatch framework */
    if (is_in) {
        uint32_t value = pio_read(NULL, port, size);
        uint64_t mask = (size < 4) ? ((1ULL << (size * 8)) - 1) : 0xFFFFFFFF;
        vmcb->state.rax = (vmcb->state.rax & ~mask) | (value & mask);
    } else {
        uint64_t mask = (size < 4) ? ((1ULL << (size * 8)) - 1) : 0xFFFFFFFF;
        uint32_t value = (uint32_t)(vmcb->state.rax & mask);
        pio_write(NULL, port, value, size);
    }

    /* Advance past I/O instruction by decoding its length from guest memory.
     * We cannot use exit_info_2 because NRIP_SAVE is not available on
     * QEMU emulated SVM, and exit_info_2 is undefined without it. */
    {
        const svm_state_t *st = svm_get_state();
        uint32_t len = (st->has_nrip && vmcb->control.nrip != 0)
            ? 0 : decode_io_insn_len(vcpu);
        vmexit_advance_rip(vcpu, len);
    }

    /* Check if PIO handler requested an interrupt injection */
    int pending_vec = device_get_pending_irq();
    if (pending_vec >= 0) {
        vmcb->control.event_inj = SVM_EVTINJ_INTERRUPT((uint8_t)pending_vec);
        kprintf("  [IRQ] Injecting vector 0x%x\n", pending_vec);
    }

    return VMEXIT_CONTINUE;
}

/* ===========================================================================
 * Guest MSR policy (SVM)
 * ===========================================================================
 * MSRs reach this handler only if the MSRPM intercepts them (svm.c passes
 * through FS/GS/KernelGsBase, STAR/LSTAR/CSTAR/SFMASK and SYSENTER_*, which
 * VMLOAD/VMSAVE swap). The allow-list below is the whole policy: each MSR is
 * either backed by the VMCB, emulated in the vCPU, or read-only with a
 * documented value. Every other MSR, including host-only ones such as
 * VM_CR (0xC0010114), VM_HSAVE_PA (0xC0010117), SYSCFG, SPEC_CTRL and the
 * performance counters, gets #GP for both RDMSR and WRMSR. The VMX side
 * (vmx_guest_test.c, vmx_emulate_rdmsr/wrmsr) follows the same list.
 */

/* Inject #GP(0). An error code is pushed only in protected mode (real-mode
 * delivery through the IVT has none). RIP is not advanced: the fault is
 * reported on the faulting instruction. */
static void svm_inject_gp(svm_vcpu_t *vcpu)
{
    if (vcpu->vmcb->state.cr0 & GCP_CR0_PE)
        svm_inject_exception_ec(vcpu, 13, 0);
    else
        svm_inject_exception(vcpu, 13);
}

static bool svm_msr_is_mtrr_range(uint32_t msr)
{
    return (msr >= 0x200 && msr <= 0x20F) ||   /* MTRR_PHYSBASE/MASK 0-7 */
           msr == 0x250 ||                     /* MTRR_FIX64K_00000 */
           msr == 0x258 || msr == 0x259 ||     /* MTRR_FIX16K_* */
           (msr >= 0x268 && msr <= 0x26F);     /* MTRR_FIX4K_* */
}

/* Returns false for #GP. */
static bool svm_guest_rdmsr(svm_vcpu_t *vcpu, uint32_t msr, uint64_t *value)
{
    vmcb_t *vmcb = vcpu->vmcb;

    switch (msr) {
    /* EFER: the guest's own. The VMCB's SVME is the hypervisor's: the
     * guest sees its own (always 0 without nested SVM). */
    case GCP_MSR_EFER:
        *value = (vmcb->state.efer & ~GCP_EFER_SVME) |
                 (nsvm_svme(vcpu) ? GCP_EFER_SVME : 0);
        return true;

    /* VMCB-backed (swapped by VMLOAD/VMSAVE; normally passed through). */
    case GCP_MSR_FS_BASE:       *value = vmcb->state.fs.base;        return true;
    case GCP_MSR_GS_BASE:       *value = vmcb->state.gs.base;        return true;
    case GCP_MSR_KERNEL_GS_BASE:*value = vmcb->state.kernel_gs_base; return true;
    case GCP_MSR_STAR:          *value = vmcb->state.star;           return true;
    case GCP_MSR_LSTAR:         *value = vmcb->state.lstar;          return true;
    case GCP_MSR_CSTAR:         *value = vmcb->state.cstar;          return true;
    case GCP_MSR_SFMASK:        *value = vmcb->state.sfmask;         return true;
    case GCP_MSR_SYSENTER_CS:   *value = vmcb->state.sysenter_cs;    return true;
    case GCP_MSR_SYSENTER_ESP:  *value = vmcb->state.sysenter_esp;   return true;
    case GCP_MSR_SYSENTER_EIP:  *value = vmcb->state.sysenter_eip;   return true;

    /* Emulated per vCPU. */
    case GCP_MSR_TSC:           *value = rdtsc() + vmcb->control.tsc_offset; return true;
    case GCP_MSR_TSC_AUX:       *value = vcpu->msr_tsc_aux;          return true;
    case GCP_MSR_PAT:           *value = vcpu->msr_pat;              return true;
    case GCP_MSR_APIC_BASE:
        *value = vcpu->msr_apic_base ? vcpu->msr_apic_base : GCP_APIC_BASE_DEFAULT;
        return true;
    case GCP_MSR_MISC_ENABLE:
        *value = vcpu->msr_misc_enable ? vcpu->msr_misc_enable : 0x1; /* fast strings */
        return true;
    case GCP_MSR_MTRR_DEF_TYPE:
        *value = vcpu->msr_mtrr_def_type ? vcpu->msr_mtrr_def_type : 0x06; /* WB */
        return true;
    case GCP_MSR_AMD_HWCR:      *value = vcpu->msr_hwcr;             return true;

    /* Read-only, fixed values. */
    case GCP_MSR_MTRRCAP:       *value = 0;   return true;  /* no var/fixed MTRRs, no WC */
    case GCP_MSR_MCG_CAP:       *value = 0;   return true;  /* no MCA banks */
    case GCP_MSR_MCG_STATUS:    *value = 0;   return true;
    case GCP_MSR_FEATURE_CONTROL:*value = 1;  return true;  /* locked, VMX off */
    case GCP_MSR_UCODE_REV:     *value = 0;   return true;  /* no microcode revision */
    case GCP_MSR_TSC_ADJUST:    *value = 0;   return true;  /* never adjusted */

    default:
        if (svm_msr_is_mtrr_range(msr)) {       /* MTRRCAP reports none */
            *value = 0;
            return true;
        }
        /* VM_CR, VM_HSAVE_PA: only with nested SVM */
        return nsvm_guest_rdmsr(vcpu, msr, value) == NSVM_MSR_OK;
    }
}

/* Returns false for #GP. */
static bool svm_guest_wrmsr(svm_vcpu_t *vcpu, uint32_t msr, uint64_t value)
{
    vmcb_t *vmcb = vcpu->vmcb;

    switch (msr) {
    case GCP_MSR_EFER: {
        uint64_t out;
        /* SVME is the guest's own only with nested SVM (nsvm_set_svme()
         * refuses it otherwise); the VMCB keeps it set because VMRUN
         * requires it. */
        if (!gcp_efer_write(vmcb->state.efer & ~GCP_EFER_SVME,
                            value & ~GCP_EFER_SVME, vmcb->state.cr0, &out))
            return false;
        if (!nsvm_set_svme(vcpu, (value & GCP_EFER_SVME) != 0))
            return false;
        vmcb->state.efer = out | GCP_EFER_SVME;
        vmcb->control.vmcb_clean &= ~VMCB_CLEAN_CR;
        return true;
    }

    case GCP_MSR_FS_BASE:
        if (!gcp_is_canonical(value)) return false;
        vmcb->state.fs.base = value;
        return true;
    case GCP_MSR_GS_BASE:
        if (!gcp_is_canonical(value)) return false;
        vmcb->state.gs.base = value;
        return true;
    case GCP_MSR_KERNEL_GS_BASE:
        if (!gcp_is_canonical(value)) return false;
        vmcb->state.kernel_gs_base = value;
        return true;
    case GCP_MSR_STAR:
        vmcb->state.star = value;
        return true;
    case GCP_MSR_LSTAR:
        if (!gcp_is_canonical(value)) return false;
        vmcb->state.lstar = value;
        return true;
    case GCP_MSR_CSTAR:
        if (!gcp_is_canonical(value)) return false;
        vmcb->state.cstar = value;
        return true;
    case GCP_MSR_SFMASK:
        if (value >> 32) return false;
        vmcb->state.sfmask = value;
        return true;
    case GCP_MSR_SYSENTER_CS:
        vmcb->state.sysenter_cs = value & 0xFFFF;
        return true;
    case GCP_MSR_SYSENTER_ESP:
        if (!gcp_is_canonical(value)) return false;
        vmcb->state.sysenter_esp = value;
        return true;
    case GCP_MSR_SYSENTER_EIP:
        if (!gcp_is_canonical(value)) return false;
        vmcb->state.sysenter_eip = value;
        return true;

    case GCP_MSR_TSC:
        vmcb->control.tsc_offset = (int64_t)(value - rdtsc());
        vmcb->control.vmcb_clean &= ~VMCB_CLEAN_INTERCEPTS; /* TSC offset group */
        return true;
    case GCP_MSR_TSC_AUX:
        if (value >> 32) return false;
        vcpu->msr_tsc_aux = value;
        return true;

    case GCP_MSR_PAT:
        if (!gcp_pat_valid(value)) return false;
        vcpu->msr_pat = value;
        /* With NPT the guest's memory types come from G_PAT; without NPT
         * the guest runs on the host PAT and the value is only stored. */
        if (vmcb->control.np_enable) {
            vmcb->state.g_pat = value;
            vmcb->control.vmcb_clean &= ~VMCB_CLEAN_NP;
        }
        return true;

    case GCP_MSR_APIC_BASE: {
        uint64_t cur = vcpu->msr_apic_base ? vcpu->msr_apic_base
                                           : GCP_APIC_BASE_DEFAULT;
        /* Reserved bits 7:0 and 9 and above MAXPHYADDR; x2APIC (EXTD) is
         * hidden; the LAPIC is emulated only at 0xFEE00000, so a move
         * elsewhere is refused instead of silently ignored. */
        if (value & (0xFFULL | (1ULL << 9) | gcp_phys_rsvd_mask()))
            return false;
        if (value & GCP_APIC_BASE_EXTD)
            return false;
        if ((value & ~0xFFFULL) != GCP_APIC_BASE_ADDR)
            return false;
        /* BSP is read-only. */
        vcpu->msr_apic_base = (value & ~GCP_APIC_BASE_BSP) |
                              (cur & GCP_APIC_BASE_BSP);
        return true;
    }

    case GCP_MSR_MISC_ENABLE:
        vcpu->msr_misc_enable = value;          /* stored, no effect */
        return true;

    case GCP_MSR_MTRR_DEF_TYPE:
        if (!gcp_mtrr_def_type_valid(value)) return false;
        vcpu->msr_mtrr_def_type = value;        /* stored, no effect */
        return true;

    case GCP_MSR_AMD_HWCR:
        /* Only McStatusWrEn (18) and TscFreqSel (24) are guest-writable,
         * and only stored. */
        if (value & ~((1ULL << 18) | (1ULL << 24))) return false;
        vcpu->msr_hwcr = value;
        return true;

    case GCP_MSR_MCG_STATUS:
        return true;                            /* no MCA: ignored */
    case GCP_MSR_UCODE_REV:
        return true;                            /* Linux writes 0 before CPUID(1) */
    case GCP_MSR_TSC_ADJUST:
        return value == 0;                      /* adjusting is not emulated */

    case GCP_MSR_MTRRCAP:                       /* read-only */
    case GCP_MSR_MCG_CAP:                       /* read-only */
    case GCP_MSR_FEATURE_CONTROL:               /* locked */
        return false;

    default:
        /* MTRRCAP reports no variable or fixed ranges; writes to them are
         * accepted and have no effect (the host's MTRRs are never touched). */
        if (svm_msr_is_mtrr_range(msr))
            return true;
        /* VM_CR, VM_HSAVE_PA: only with nested SVM */
        return nsvm_guest_wrmsr(vcpu, msr, value) == NSVM_MSR_OK;
    }
}

/**
 * Handle MSR access exit
 */
vmexit_result_t handle_exit_msr(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    exit_stats.msr_exits++;

    /* EXITINFO1 bit 0: 1=WRMSR, 0=RDMSR */
    bool is_write = (vmcb->control.exit_info_1 & 1) != 0;
    uint32_t msr = (uint32_t)vcpu->rcx;
    bool ok;

    if (!vcpu->linux_guest) {
        kprintf("  [EXIT] %s MSR 0x%x\n", is_write ? "WRMSR" : "RDMSR", msr);
    }

    if (is_write) {
        /* WRMSR: value in EDX:EAX */
        uint64_t value = ((uint64_t)(uint32_t)vcpu->rdx << 32) |
                         (uint32_t)vmcb->state.rax;
        ok = svm_guest_wrmsr(vcpu, msr, value);
    } else {
        uint64_t value = 0;
        ok = svm_guest_rdmsr(vcpu, msr, &value);
        if (ok) {
            vmcb->state.rax = (uint32_t)value;
            vcpu->rdx = (uint32_t)(value >> 32);
        }
    }

    if (!ok) {
        static unsigned int gp_logged;
        if (!vcpu->linux_guest || gp_logged < 32) {
            gp_logged++;
            kprintf("  [EXIT] %s MSR 0x%x not allowed -> #GP\n",
                    is_write ? "WRMSR" : "RDMSR", msr);
        }
        svm_inject_gp(vcpu);
        return VMEXIT_CONTINUE;
    }

    /* Advance past MSR instruction (2 bytes: 0F 30 or 0F 32) */
    vmexit_advance_rip(vcpu, 2);

    return VMEXIT_CONTINUE;
}

/**
 * Handle XSETBV exit. The value is checked against the rules the CPU would
 * apply (and against what CPUID told the guest), kept in vcpu->xcr0, and
 * loaded into the hardware XCR0 by svm_vmrun() before the next VMRUN.
 */
static vmexit_result_t handle_exit_xsetbv(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    uint32_t index = (uint32_t)vcpu->rcx;
    uint64_t value = ((uint64_t)(uint32_t)vcpu->rdx << 32) |
                     (uint32_t)vmcb->state.rax;
    /* handle_exit_cpuid reports only x87|SSE in leaf 0Dh to Linux guests. */
    uint64_t offered = vcpu->linux_guest ?
                       (GCP_XFEATURE_FP | GCP_XFEATURE_SSE) : ~0ULL;

    if (!(vmcb->state.cr4 & GCP_CR4_OSXSAVE)) {
        svm_inject_exception(vcpu, 6);          /* #UD */
        return VMEXIT_CONTINUE;
    }
    if (!gcp_xsetbv_valid(index, value, offered, vmcb->state.cpl)) {
        if (!vcpu->linux_guest)
            kprintf("  [EXIT] XSETBV XCR%u=0x%llx invalid -> #GP\n",
                    index, (unsigned long long)value);
        svm_inject_gp(vcpu);
        return VMEXIT_CONTINUE;
    }
    vcpu->xcr0 = value;
    if (!vcpu->linux_guest)
        kprintf("  [EXIT] XSETBV XCR0=0x%llx\n", (unsigned long long)value);
    vmexit_advance_rip(vcpu, 3);                /* 0F 01 D1 */
    return VMEXIT_CONTINUE;
}

/**
 * Handle VMMCALL (hypercall) exit
 */
vmexit_result_t handle_exit_vmmcall(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    exit_stats.vmmcall_exits++;
    
    /* Get hypercall number from RAX */
    uint64_t call_nr = vmcb->state.rax;
    
    if (!g_vmexit_quiet)
        kprintf("  [EXIT] VMMCALL hypercall=0x%llx\n", (unsigned long long)call_nr);
    
    /* Advance past VMMCALL instruction (3 bytes: 0F 01 D9) */
    vmexit_advance_rip(vcpu, 3);
    
    /* Handle hypercalls */
    switch (call_nr) {
        case HYPERCALL_EXIT:
            kprintf("  [HYPERCALL] Guest requested exit\n");
            vmcb->state.rax = 0;  /* Success */
            return VMEXIT_HYPERCALL_EXIT;
            
        case HYPERCALL_PRINT:
            /* RBX = character to print */
            kprintf("  [HYPERCALL] Print: '%c'\n", (char)vcpu->rbx);
            vmcb->state.rax = 0;
            break;
            
        case HYPERCALL_INFO:
            /* Return hypervisor info */
            vmcb->state.rax = 0x00010000;  /* Version 1.0 */
            vcpu->rbx = 0x51564952;        /* "QVIR" */
            vcpu->rcx = 0;                  /* Features */
            vcpu->rdx = 0;                  /* Reserved */
            break;
            
        default:
            kprintf("  [HYPERCALL] Unknown hypercall 0x%llx\n", 
                    (unsigned long long)call_nr);
            vmcb->state.rax = (uint64_t)-1;  /* Error */
            break;
    }
    
    return VMEXIT_CONTINUE;
}

/**
 * Handle VMRUN exit (guest tried nested virtualization)
 */
vmexit_result_t handle_exit_vmrun(svm_vcpu_t *vcpu)
{
    (void)vcpu;  /* Unused for now */
    exit_stats.unhandled_exits++;
    
    kprintf("  [EXIT] VMRUN - Nested virtualization not supported\n");
    
    /* Inject #UD to guest */
    svm_inject_exception(vcpu, 6);  /* #UD = vector 6 */
    
    return VMEXIT_CONTINUE;
}

/**
 * Handle shutdown exit (triple fault)
 */
vmexit_result_t handle_exit_shutdown(svm_vcpu_t *vcpu)
{
    (void)vcpu;
    exit_stats.shutdown_exits++;
    
    kprintf("  [EXIT] SHUTDOWN - Triple fault or explicit shutdown\n");
    
    /* Dump guest state for debugging */
    svm_dump_vcpu(vcpu);
    
    return VMEXIT_SHUTDOWN;
}

/**
 * Handle exception exit
 *
 * For Linux guests, most exceptions must be reflected back into the guest
 * (Linux installs its own IDT and expects to handle #PF, #GP, etc.).
 * For test guests, we still stop on exceptions.
 */
vmexit_result_t handle_exit_exception(svm_vcpu_t *vcpu, uint8_t vector)
{
    vmcb_t *vmcb = vcpu->vmcb;
    exit_stats.exception_exits++;

    static const char *exception_names[] = {
        "#DE", "#DB", "NMI", "#BP", "#OF", "#BR", "#UD", "#NM",
        "#DF", "Coproc", "#TS", "#NP", "#SS", "#GP", "#PF", "Rsv",
        "#MF", "#AC", "#MC", "#XF", "#VE", "#CP"
    };

    const char *name = (vector < 22) ? exception_names[vector] : "Unknown";
    uint64_t error_code = vmcb->control.exit_info_1;

    /* In Linux guest mode, reflect exceptions back to the guest */
    if (vcpu->linux_guest) {
        /* #PF: set guest CR2 to faulting address */
        if (vector == 14) {
            vmcb->state.cr2 = vmcb->control.exit_info_2;
        }

        /* Exceptions with error codes: #DF(8), #TS(10), #NP(11), #SS(12),
         * #GP(13), #PF(14), #AC(17), #CP(21) */
        bool has_error_code = (vector == 8 || vector == 10 || vector == 11 ||
                               vector == 12 || vector == 13 || vector == 14 ||
                               vector == 17 || vector == 21);

        if (has_error_code) {
            svm_inject_exception_ec(vcpu, vector, (uint32_t)error_code);
        } else {
            svm_inject_exception(vcpu, vector);
        }
        return VMEXIT_CONTINUE;
    }

    /* Test guest mode: log and stop */
    kprintf("  [EXIT] Exception %s (vector %d) at RIP=0x%llx\n",
            name, vector, (unsigned long long)vmcb->state.rip);

    if (error_code != 0) {
        kprintf("         Error code: 0x%llx\n",
                (unsigned long long)error_code);
    }

    if (vector == 14) {
        kprintf("         Fault address (CR2): 0x%llx\n",
                (unsigned long long)vmcb->state.cr2);
    }

    return VMEXIT_ERROR;
}

/**
 * Get pointer to an SVM guest register by x86 encoding index.
 * 0=RAX, 1=RCX, 2=RDX, 3=RBX, 4=RSP, 5=RBP, 6=RSI, 7=RDI, 8-15=R8-R15
 */
static uint64_t *svm_get_reg(svm_vcpu_t *vcpu, int reg_idx)
{
    switch (reg_idx) {
    case 0:  return &vcpu->vmcb->state.rax;
    case 1:  return &vcpu->rcx;
    case 2:  return &vcpu->rdx;
    case 3:  return &vcpu->rbx;
    case 4:  return (uint64_t *)&vcpu->vmcb->state.rsp;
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
 * Handle MMIO access via NPT fault.
 * Decodes the faulting instruction, dispatches to MMIO, updates guest state.
 */
static vmexit_result_t handle_npf_mmio(svm_vcpu_t *vcpu, uint64_t gpa)
{
    vmcb_t *vmcb = vcpu->vmcb;

    uint64_t rip = vmcb->state.rip;
    uint8_t insn[15];
    int insn_bytes = svm_fetch_insn(vcpu, insn, (int)sizeof(insn));
    if (insn_bytes == 0) {
        kprintf("  [MMIO] Cannot fetch instruction at RIP=0x%llx\n",
                (unsigned long long)rip);
        return VMEXIT_ERROR;
    }

    /* Determine CPU mode from CS attributes */
    int mode = INSN_MODE_16;
    uint16_t cs_attrib = vmcb->state.cs.attrib;
    if (cs_attrib & (1 << 9))        /* L bit — 64-bit */
        mode = INSN_MODE_64;
    else if (cs_attrib & (1 << 10))   /* D bit — 32-bit */
        mode = INSN_MODE_32;

    /* Decode instruction */
    insn_mmio_decode_t decode;
    if (insn_decode_mmio(insn, insn_bytes, mode, &decode) != 0 || !decode.valid) {
        kprintf("  [MMIO] Failed to decode instruction at RIP=0x%llx\n",
                (unsigned long long)rip);
        return VMEXIT_ERROR;
    }

    if (!vcpu->linux_guest && !g_vmexit_quiet) {
        kprintf("  [MMIO] %s size=%d reg=%d at GPA=0x%llx (insn_len=%d)\n",
                decode.is_write ? "WRITE" : "READ",
                decode.access_size, decode.reg_index,
                (unsigned long long)gpa, decode.insn_len);
    }

    if (decode.is_write) {
        uint64_t *reg = decode.has_imm ? NULL : svm_get_reg(vcpu, decode.reg_index);
        uint64_t val = insn_mmio_store_value(&decode, reg);
        mmio_write(NULL, gpa, val, decode.access_size);
    } else {
        uint64_t val = mmio_read(NULL, gpa, decode.access_size);
        insn_mmio_load_apply(&decode, val, svm_get_reg(vcpu, decode.reg_index));
    }

    /* Advance RIP past the decoded instruction */
    vmcb->state.rip += decode.insn_len;

    return VMEXIT_CONTINUE;
}

/**
 * Handle LAPIC MMIO via NPF
 *
 * When the guest accesses 0xFEE00xxx, the NPF fires because the LAPIC page
 * is not mapped in NPT. We decode the instruction, dispatch the read/write
 * to our LAPIC emulation, and advance RIP.
 */
static vmexit_result_t handle_npf_lapic(svm_vcpu_t *vcpu, uint64_t gpa)
{
    vmcb_t *vmcb = vcpu->vmcb;
    uint64_t offset = gpa - LAPIC_BASE_ADDR;

    uint64_t rip = vmcb->state.rip;
    uint8_t insn[15];
    int insn_bytes = svm_fetch_insn(vcpu, insn, (int)sizeof(insn));
    if (insn_bytes == 0) {
        kprintf("  [LAPIC] Cannot fetch instruction at RIP=0x%llx\n",
                (unsigned long long)rip);
        return VMEXIT_ERROR;
    }

    /* Determine CPU mode */
    int mode = INSN_MODE_16;
    uint16_t cs_attrib = vmcb->state.cs.attrib;
    if (cs_attrib & (1 << 9))
        mode = INSN_MODE_64;
    else if (cs_attrib & (1 << 10))
        mode = INSN_MODE_32;

    /* Decode instruction */
    insn_mmio_decode_t decode;
    if (insn_decode_mmio(insn, insn_bytes, mode, &decode) != 0 || !decode.valid) {
        kprintf("  [LAPIC] Failed to decode instruction at RIP=0x%llx\n",
                (unsigned long long)rip);
        return VMEXIT_ERROR;
    }

    if (decode.is_write) {
        uint64_t *reg = decode.has_imm ? NULL : svm_get_reg(vcpu, decode.reg_index);
        uint64_t val = insn_mmio_store_value(&decode, reg);
        lapic_mmio_write(vcpu, offset, val);
    } else {
        uint64_t val = lapic_mmio_read(vcpu, offset);
        insn_mmio_load_apply(&decode, val, svm_get_reg(vcpu, decode.reg_index));
    }

    vmcb->state.rip += decode.insn_len;
    return VMEXIT_CONTINUE;
}

/**
 * Handle nested page fault
 */
vmexit_result_t handle_exit_npf(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    exit_stats.npf_exits++;

    uint64_t error = vmcb->control.exit_info_1;
    uint64_t gpa = vmcb->control.exit_info_2;

    if (!vcpu->linux_guest && !g_vmexit_quiet) {
        kprintf("  [EXIT] Nested Page Fault at GPA=0x%llx\n",
                (unsigned long long)gpa);
        kprintf("         Error: P=%d W=%d U=%d RSVD=%d ID=%d\n",
                (int)(error & 1),
                (int)((error >> 1) & 1),
                (int)((error >> 2) & 1),
                (int)((error >> 3) & 1),
                (int)((error >> 4) & 1));
    }

    /* LAPIC MMIO: 0xFEE00000 - 0xFEE00FFF */
    if (vcpu->linux_guest &&
        gpa >= LAPIC_BASE_ADDR && gpa < LAPIC_BASE_ADDR + LAPIC_SIZE) {
        return handle_npf_lapic(vcpu, gpa);
    }

    /* If vCPU has NPT context, try to handle the fault */
    if (vcpu->npt && vcpu->use_npt) {
        npt_fault_info_t fault;
        int ret;

        /* Parse fault information */
        npt_parse_fault(error, gpa, &fault);

        /* Try to handle the fault (map page on demand) */
        ret = npt_handle_fault(vcpu->npt, &fault);
        if (ret == 0) {
            if (!vcpu->linux_guest) {
                kprintf("  [NPF] Page mapped, resuming guest\n");
            }
            return VMEXIT_CONTINUE;
        }

        /* NPT mapping failed — try MMIO dispatch */
        if (!vcpu->linux_guest && !g_vmexit_quiet) {
            kprintf("  [NPF] Page mapping failed, trying MMIO dispatch\n");
        }

        /* For MMIO in long mode, we need GVA→GPA translation for instruction fetch */
        return handle_npf_mmio(vcpu, gpa);
    } else {
        kprintf("  [NPF] No NPT context for vCPU\n");
    }

    return VMEXIT_ERROR;
}

/**
 * Handle CR access exit
 *
 * SVM exit codes: 0x00-0x0F = CR0-CR15 READ, 0x10-0x1F = CR0-CR15 WRITE
 * EXITINFO1 bits[3:0] = GPR index that holds source/dest value
 */
vmexit_result_t handle_exit_cr_access(svm_vcpu_t *vcpu, uint64_t exit_code)
{
    vmcb_t *vmcb = vcpu->vmcb;
    exit_stats.cr_exits++;

    bool is_write = (exit_code >= 0x10);
    int cr_num = (int)(exit_code & 0xF);
    int gpr_idx = (int)(vmcb->control.exit_info_1 & 0xF);
    uint64_t *gpr = svm_get_reg(vcpu, gpr_idx);

    if (!gpr) {
        vmexit_advance_rip(vcpu, 3);
        return VMEXIT_CONTINUE;
    }

    if (is_write) {
        /* MOV CRn, reg. The intercept is taken before the CPU checks the
         * value, so check it here as MOV CR would (#GP, RIP not advanced);
         * an invalid value would otherwise fail the next VMRUN. */
        uint64_t val = *gpr;
        uint64_t efer = vmcb->state.efer;
        bool ok = true;

        switch (cr_num) {
        case 0: {
            uint64_t old_cr0 = vmcb->state.cr0;
            uint64_t new_cr0 = 0;
            bool long64 = (efer & GCP_EFER_LMA) &&
                          (vmcb->state.cs.attrib & BIT(9));    /* CS.L */

            ok = gcp_cr0_write(old_cr0, val, efer, vmcb->state.cr4,
                               long64, &new_cr0);
            if (!ok)
                break;
            vmcb->state.cr0 = new_cr0;

            /* Activate long mode: PG set and EFER.LME set -> set EFER.LMA */
            if ((new_cr0 & GCP_CR0_PG) && (vmcb->state.efer & GCP_EFER_LME)) {
                vmcb->state.efer |= GCP_EFER_LMA;
            }
            /* Deactivate long mode: PG cleared */
            if (!(new_cr0 & GCP_CR0_PG) && (old_cr0 & GCP_CR0_PG)) {
                vmcb->state.efer &= ~GCP_EFER_LMA;
            }

            vmcb->control.vmcb_clean &= ~VMCB_CLEAN_CR;
            break;
        }
        case 3: {
            uint64_t new_cr3 = 0;
            ok = gcp_cr3_write(val, efer, vmcb->state.cr4, &new_cr3);
            if (!ok)
                break;
            vmcb->state.cr3 = new_cr3;
            vmcb->control.vmcb_clean &= ~VMCB_CLEAN_CR;
            break;
        }
        case 4: {
            uint64_t allowed = gcp_host_caps()->cr4_supported;
            if (vcpu->linux_guest)
                allowed &= ~GCP_CR4_PCIDE;  /* PCID is hidden in its CPUID */
            ok = gcp_cr4_write(vmcb->state.cr4, val, efer, vmcb->state.cr3,
                               allowed);
            if (!ok)
                break;
            vmcb->state.cr4 = val;
            vmcb->control.vmcb_clean &= ~VMCB_CLEAN_CR;
            break;
        }
        case 8:
            if (val & ~0xFULL) {            /* bits 63:4 reserved */
                ok = false;
                break;
            }
            vmcb->control.v_tpr = (uint8_t)(val & 0xF);
            break;
        default:
            break;
        }

        if (!ok) {
            static unsigned int cr_gp_logged;
            if (!vcpu->linux_guest || cr_gp_logged < 32) {
                cr_gp_logged++;
                kprintf("  [EXIT] MOV CR%d, 0x%llx invalid -> #GP\n",
                        cr_num, (unsigned long long)val);
            }
            svm_inject_gp(vcpu);
            return VMEXIT_CONTINUE;
        }
    } else {
        /* MOV reg, CRn */
        uint64_t val = 0;

        switch (cr_num) {
        case 0:  val = vmcb->state.cr0; break;
        case 2:  val = vmcb->state.cr2; break;
        case 3:  val = vmcb->state.cr3; break;
        case 4:  val = vmcb->state.cr4; break;
        case 8:  val = vmcb->control.v_tpr; break;
        default: break;
        }

        *gpr = val;
    }

    vmexit_advance_rip(vcpu, 3);
    return VMEXIT_CONTINUE;
}

/* ===========================================================================
 * Main Exit Handler
 * ===========================================================================
 */

/**
 * Main VM exit handler - dispatches to specific handlers
 */
vmexit_result_t svm_handle_exit(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;
    uint64_t exit_code = vmcb->control.exit_code;
    
    exit_stats.total_exits++;
    vcpu->exit_count++;
    vcpu->last_exit_code = exit_code;

    /* Nested SVM (boot/svm_nested.h): L1's SVM instructions, and every L2
     * exit that goes to L1 or is an NPT02 fill. The other L2 exits are
     * handled below, on VMCB02. */
    if (vcpu->nested) {
        vmexit_result_t nres;
        if (nsvm_handle_exit(vcpu, &nres))
            return nres;
    }

    /* For Linux guests: check LAPIC timer, PIT timer, and inject
     * interrupts. With nested SVM they are L1's: not while L2 runs (L1
     * gets #VMEXIT(INTR) before the next entry when it intercepts INTR,
     * nsvm_prepare_entry()) and not while L1 has GIF clear. */
    if (vcpu->linux_guest &&
        !(vcpu->nested && (nsvm_in_l2(vcpu) || !nsvm_l1_gif(vcpu)))) {
        /* LAPIC timer (primary timer after early boot) */
        if (!vcpu->pending_event && vmexit_guest_interruptible(vcpu)) {
            lapic_check_timer(vcpu);
        }

        guest_pit_check_timer();

        /* If a PIC interrupt is pending and guest is interruptible, inject it */
        if (guest_pic_has_irq() && !vcpu->pending_event) {
            if (vmexit_guest_interruptible(vcpu)) {
                int vec = guest_pic_get_vector();
                if (vec >= 0) {
                    svm_inject_interrupt(vcpu, (uint8_t)vec);
                }
            } else {
                /* Request VINTR exit when guest becomes interruptible */
                vmcb->control.intercept_misc1 |= SVM_INTERCEPT_VINTR;
                vmcb->control.v_irq = 1;
                vmcb->control.v_intr_vector = 0;
            }
        }
    }

    /* Dispatch based on exit code */
    switch (exit_code) {
        /* HLT instruction */
        case SVM_EXIT_HLT:
            return handle_exit_hlt(vcpu);
            
        /* CPUID instruction */
        case SVM_EXIT_CPUID:
            return handle_exit_cpuid(vcpu);
            
        /* I/O instructions */
        case SVM_EXIT_IOIO:
            return handle_exit_ioio(vcpu);
            
        /* MSR access */
        case SVM_EXIT_MSR:
            return handle_exit_msr(vcpu);
            
        /* Hypercall */
        case SVM_EXIT_VMMCALL:
            return handle_exit_vmmcall(vcpu);
            
        /* SVM instructions (nested virt attempts) */
        case SVM_EXIT_VMRUN:
            return handle_exit_vmrun(vcpu);
            
        /* SVM is hidden from guests (CPUID 80000001h:ECX[2]). These are
         * intercepted in svm_vmcb_init() because the guest's EFER.SVME is
         * 1 and they would otherwise run against the host's GIF or at
         * physical addresses the guest picks. */
        case SVM_EXIT_VMLOAD:
        case SVM_EXIT_VMSAVE:
        case SVM_EXIT_STGI:
        case SVM_EXIT_CLGI:
        case SVM_EXIT_SKINIT:
        case SVM_EXIT_INVLPGA:
            kprintf("  [EXIT] SVM instruction (nested virt) - injecting #UD\n");
            svm_inject_exception(vcpu, 6);
            return VMEXIT_CONTINUE;

        /* XSETBV */
        case SVM_EXIT_XSETBV:
            return handle_exit_xsetbv(vcpu);
            
        /* Shutdown */
        case SVM_EXIT_SHUTDOWN:
            return handle_exit_shutdown(vcpu);
            
        /* Nested page fault */
        case SVM_EXIT_NPF:
            return handle_exit_npf(vcpu);
            
        /* Interrupts */
        case SVM_EXIT_INTR:
            exit_stats.interrupt_exits++;
            if (!vcpu->linux_guest)
                kprintf("  [EXIT] Physical interrupt\n");
            return VMEXIT_CONTINUE;

        case SVM_EXIT_NMI:
            if (!vcpu->linux_guest)
                kprintf("  [EXIT] NMI\n");
            return VMEXIT_CONTINUE;
            
        case SVM_EXIT_VINTR:
            /* Virtual interrupt window opened — clear VINTR intercept
             * and inject any pending PIC interrupt */
            vmcb->control.intercept_misc1 &= ~SVM_INTERCEPT_VINTR;
            vmcb->control.v_irq = 0;
            return VMEXIT_CONTINUE;
            
        /* CR access */
        case SVM_EXIT_CR0_READ ... SVM_EXIT_CR15_WRITE:
            return handle_exit_cr_access(vcpu, exit_code);
            
        /* Exceptions */
        case SVM_EXIT_EXCP_DE ... SVM_EXIT_EXCP_SX:
            return handle_exit_exception(vcpu, (uint8_t)(exit_code - SVM_EXIT_EXCP_BASE));
            
        /* Pause instruction (can be used for spinlock optimization) */
        case SVM_EXIT_PAUSE:
            vmexit_advance_rip(vcpu, 2);  /* PAUSE = F3 90 */
            return VMEXIT_CONTINUE;
            
        /* INIT signal — used during SMP boot, absorb and continue */
        case SVM_EXIT_INIT:
            return VMEXIT_CONTINUE;

        /* RDTSC/RDTSCP */
        case SVM_EXIT_RDTSC:
        case SVM_EXIT_RDTSCP:
            {
                uint64_t tsc = rdtsc() + vmcb->control.tsc_offset;
                vmcb->state.rax = (uint32_t)tsc;
                vcpu->rdx = (uint32_t)(tsc >> 32);
                if (exit_code == SVM_EXIT_RDTSCP) {
                    /* The guest's TSC_AUX (the hardware holds the host's) */
                    vcpu->rcx = (uint32_t)vcpu->msr_tsc_aux;
                }
                vmexit_advance_rip(vcpu, (exit_code == SVM_EXIT_RDTSC) ? 2 : 3);
            }
            return VMEXIT_CONTINUE;
            
        /* Unknown/unhandled exit */
        default:
            exit_stats.unhandled_exits++;
            kprintf("  [EXIT] Unhandled exit code: 0x%llx (%s)\n",
                    (unsigned long long)exit_code,
                    svm_exit_code_name(exit_code));
            kprintf("         EXITINFO1: 0x%llx\n", 
                    (unsigned long long)vmcb->control.exit_info_1);
            kprintf("         EXITINFO2: 0x%llx\n", 
                    (unsigned long long)vmcb->control.exit_info_2);
            kprintf("         Guest RIP: 0x%llx\n",
                    (unsigned long long)vmcb->state.rip);
            return VMEXIT_UNHANDLED;
    }
}

/* ===========================================================================
 * Statistics Functions
 * ===========================================================================
 */

const vmexit_stats_t *vmexit_get_stats(void)
{
    return &exit_stats;
}

void vmexit_reset_stats(void)
{
    memset(&exit_stats, 0, sizeof(exit_stats));
}

void vmexit_dump_stats(void)
{
    kprintf("\n=== VM Exit Statistics ===\n");
    kprintf("Total exits:      %llu\n", (unsigned long long)exit_stats.total_exits);
    kprintf("HLT exits:        %llu\n", (unsigned long long)exit_stats.hlt_exits);
    kprintf("CPUID exits:      %llu\n", (unsigned long long)exit_stats.cpuid_exits);
    kprintf("I/O exits:        %llu\n", (unsigned long long)exit_stats.ioio_exits);
    kprintf("MSR exits:        %llu\n", (unsigned long long)exit_stats.msr_exits);
    kprintf("VMMCALL exits:    %llu\n", (unsigned long long)exit_stats.vmmcall_exits);
    kprintf("CR exits:         %llu\n", (unsigned long long)exit_stats.cr_exits);
    kprintf("Exception exits:  %llu\n", (unsigned long long)exit_stats.exception_exits);
    kprintf("Interrupt exits:  %llu\n", (unsigned long long)exit_stats.interrupt_exits);
    kprintf("NPF exits:        %llu\n", (unsigned long long)exit_stats.npf_exits);
    kprintf("Shutdown exits:   %llu\n", (unsigned long long)exit_stats.shutdown_exits);
    kprintf("Unhandled exits:  %llu\n", (unsigned long long)exit_stats.unhandled_exits);
    kprintf("===========================\n\n");
}
