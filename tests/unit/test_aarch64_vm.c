/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - AArch64 VM layer and guest device tree, on the build host
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Runs hypervisor/arch/aarch64/vm/vm.c (with the real vGIC, stage 2 and
 * exit decoding) against a scripted world switch: PSCI CPU_ON/OFF,
 * AFFINITY_INFO and SYSTEM_OFF as a guest calls them, the vCPU reset
 * state, the lazy FP/SIMD switch, ID registers with the unsupported
 * features hidden, UNDEFINED injected for what is not emulated, guest
 * SGIs and the kicks they send, physical interrupts read and forwarded
 * (the virtual timer, a passed-through SPI), redistributor MMIO; and
 * vm/fdt.c: the device tree a Linux guest boots with, read back.
 */

#include "aarch64_host.h"

#include "../../hypervisor/arch/aarch64/el2/el2_exit.c"
#include "../../hypervisor/arch/aarch64/el2/el2_init.c"
#include "../../hypervisor/arch/aarch64/gic/vgic.c"
#include "../../hypervisor/arch/aarch64/stage2/stage2.c"
#include "../../hypervisor/arch/aarch64/vm/fdt.c"
#include "../../hypervisor/arch/aarch64/vm/vm.c"

/* --- the physical GIC, CPUs and FP registers, faked ---------------------- */

static uint64_t fake_lr[16];
uint32_t gic_get_num_lrs(void) { return 4; }
uint32_t gic_get_num_pri_bits(void) { return 5; }
void gic_write_lr(uint32_t lr, uint64_t val) { fake_lr[lr] = val; }
uint64_t gic_read_lr(uint32_t lr) { return fake_lr[lr]; }

static uint64_t phys_route[1024];
static uint8_t phys_enabled[1024], phys_setup[1024];
void gic_set_irq_target(uint32_t intid, uint64_t mpidr) { phys_route[intid] = mpidr; }
void gic_enable_irq(uint32_t intid) { phys_enabled[intid] = 1; }
void gic_disable_irq(uint32_t intid) { phys_enabled[intid] = 0; }
void gic_spi_hyp_setup(uint32_t intid) { phys_setup[intid] = 1; }

static int sgis_to[16];
void gic_send_sgi(uint32_t cpu, uint32_t sgi) {
    if (sgi == GIC_SGI_KICK && cpu < 16)
        sgis_to[cpu]++;
}

static uint32_t cur_cpu;
uint32_t el2_cpu_index(void) { return cur_cpu; }
void el2_vectors(void) {}

static vcpu_fp_regs_t live_fp; /* "the FP registers" of this CPU */
static int fp_saves, fp_restores;
void fpsimd_save(vcpu_fp_regs_t *fp) {
    *fp = live_fp;
    fp_saves++;
}
void fpsimd_restore(const vcpu_fp_regs_t *fp) {
    live_fp = *fp;
    fp_restores++;
}

/* Physical interrupt acknowledge: a queue of INTIDs, then 1023 */
static uint32_t iar_q[8];
static int iar_n, iar_i;
static int read_hook(const char *name, uint64_t *val) {
    if (strcmp(name, ICC_IAR1_EL1) == 0) {
        *val = iar_i < iar_n ? iar_q[iar_i++] : 1023;
        return 1;
    }
    return 0;
}

/* --- the scripted world switch ------------------------------------------ */

typedef uint64_t (*step_fn)(vcpu_state_t *st);
static step_fn script[32];
static int nsteps, step;
static vcpu_state_t entry_seen[32]; /* the state at each entry */
static uint64_t cptr_seen[32];

uint64_t el2_vcpu_run(vcpu_state_t *st) {
    entry_seen[step] = *st;
    cptr_seen[step] = host_sysreg_get("cptr_el2");
    if (step >= nsteps) {
        /* out of script: power the VM off */
        st->esr_el2 = (uint64_t)ESR_EC_HVC64 << 26 | ESR_IL;
        st->gp.x[0] = 0x84000008;
        return EL2_EXC_SYNC;
    }
    return script[step++](st);
}

static void run_script(void) { step = 0; }

#define EC(ec) ((uint64_t)(ec) << ESR_EC_SHIFT | ESR_IL)
#define SYSREG_ISS(op0, op1, crn, crm, op2, rt, read)                          \
    ((uint64_t)(op0) << 20 | (uint64_t)(op2) << 17 | (uint64_t)(op1) << 14 |   \
     (uint64_t)(crn) << 10 | (uint64_t)(rt) << 5 | (uint64_t)(crm) << 1 | (read))

static vm_t vm;
static uint64_t pc_before[32];

static uint64_t s_fp(vcpu_state_t *st) {
    pc_before[step - 1] = st->gp.pc;
    st->esr_el2 = EC(ESR_EC_FP_ASIMD);
    return EL2_EXC_SYNC;
}
static uint64_t s_fp_use(vcpu_state_t *st) { /* the guest's FP code, after the trap */
    live_fp.q[3] = 0xF00D;
    live_fp.fpcr = 0x3000000;
    st->esr_el2 = EC(ESR_EC_SYS64) | SYSREG_ISS(3, 0, 0, 4, 0, 5, 1); /* MRS x5, ID_AA64PFR0_EL1 */
    pc_before[step - 1] = st->gp.pc;
    return EL2_EXC_SYNC;
}
static uint64_t s_isar1(vcpu_state_t *st) {
    st->esr_el2 = EC(ESR_EC_SYS64) | SYSREG_ISS(3, 0, 0, 6, 1, 31, 1); /* MRS xzr, ISAR1 */
    return EL2_EXC_SYNC;
}
static uint64_t s_unknown_sysreg(vcpu_state_t *st) {
    pc_before[step - 1] = st->gp.pc;
    st->sys.vbar_el1 = 0x48100000;
    st->gp.pstate = 0x3C5;
    st->esr_el2 = EC(ESR_EC_SYS64) | SYSREG_ISS(3, 4, 1, 1, 0, 2, 1); /* MRS x2, HCR_EL2 */
    return EL2_EXC_SYNC;
}
static uint64_t s_cntp(vcpu_state_t *st) {
    st->gp.pstate = 0x3C5;
    st->gp.x[7] = 0x1234;
    st->esr_el2 = EC(ESR_EC_SYS64) | SYSREG_ISS(3, 3, 14, 2, 1, 7, 1); /* MRS x7, CNTP_CTL */
    return EL2_EXC_SYNC;
}
static uint64_t s_sgi(vcpu_state_t *st) {
    st->gp.x[9] = (3ULL << 24) | 0x2; /* SGI 3 to vCPU 1 */
    st->esr_el2 = EC(ESR_EC_SYS64) | SYSREG_ISS(3, 0, 12, 11, 5, 9, 0);
    return EL2_EXC_SYNC;
}
static uint64_t s_timer_irq(vcpu_state_t *st) {
    (void)st;
    iar_q[0] = GIC_PPI_VTIMER;
    iar_q[1] = GIC_SGI_KICK;
    iar_n = 2;
    iar_i = 0;
    return EL2_EXC_IRQ;
}
static uint64_t s_uart_irq(vcpu_state_t *st) {
    (void)st;
    iar_q[0] = 33;
    iar_n = 1;
    iar_i = 0;
    return EL2_EXC_IRQ;
}
static uint64_t s_waker(vcpu_state_t *st) { /* STR w4, [GICR0 + WAKER] */
    uint64_t ipa = VM_GICR_IPA + GICR_WAKER;
    st->gp.x[4] = 0;
    st->far_el2 = ipa;
    st->hpfar_el2 = (ipa >> 12) << 4;
    st->esr_el2 = EC(ESR_EC_DABT_LOW) | ESR_DABT_ISV | (2ULL << ESR_DABT_SAS_SHIFT) |
                  (4ULL << ESR_DABT_SRT_SHIFT) | ESR_DABT_WnR | FSC_TRANS_L3;
    return EL2_EXC_SYNC;
}
static uint64_t s_cpu_on(vcpu_state_t *st) {
    st->gp.x[0] = 0xC4000003;
    st->gp.x[1] = 1;
    st->gp.x[2] = 0x48300000;
    st->gp.x[3] = 0xABCD;
    st->esr_el2 = EC(ESR_EC_HVC64);
    return EL2_EXC_SYNC;
}
static uint64_t s_bad_mmio(vcpu_state_t *st) {
    uint64_t ipa = 0x0A000000;
    st->far_el2 = ipa;
    st->hpfar_el2 = (ipa >> 12) << 4;
    st->esr_el2 = EC(ESR_EC_DABT_LOW) | ESR_DABT_ISV | (2ULL << ESR_DABT_SAS_SHIFT) |
                  FSC_TRANS_L3;
    st->gp.pc = 0x48201234;
    return EL2_EXC_SYNC;
}

/* --- tests --------------------------------------------------------------- */

static void setup(uint32_t ncpu) {
    memset(fake_lr, 0, sizeof(fake_lr));
    memset(sgis_to, 0, sizeof(sgis_to));
    memset(fp_owner, 0, sizeof(fp_owner));
    host_log_reset();
    host_sysreg_set("midr_el1", 0x410FD083);
    CHECK(vm_init(&vm, 1, ncpu, 64, 40) == 0, "vm_init: %u vCPUs", ncpu);
}

static void test_init(void) {
    printf("\n[vm_init]\n");
    CHECK(vm_init(&vm, 1, 0, 64, 40) < 0, "0 vCPUs refused");
    CHECK(vm_init(&vm, 1, VM_MAX_VCPUS + 1, 64, 40) < 0, "too many refused");
    setup(2);
    CHECK((vm.hcr & (HCR_VM | HCR_RW | HCR_IMO | HCR_FMO | HCR_AMO | HCR_TSC | HCR_TID3)) ==
              (HCR_VM | HCR_RW | HCR_IMO | HCR_FMO | HCR_AMO | HCR_TSC | HCR_TID3),
          "HCR: stage 2, AArch64 EL1, interrupts and SMC to EL2, ID registers trapped");
    CHECK(!(vm.hcr & (HCR_TVM | HCR_TRVM | HCR_TWI | HCR_TWE)),
          "HCR: the guest owns its MMU registers and idles in WFI itself");
    CHECK(vm.vcpu[0].power == VM_VCPU_OFF && vm.vcpu[1].power == VM_VCPU_OFF,
          "vCPUs start powered off");
    CHECK(vm.vgic.cpu[1].private_irqs[27].hw && vm.vgic.cpu[1].private_irqs[27].hw_intid == 27,
          "virtual timer PPI 27 backed by the physical one");
    CHECK(vm.vgic.gicd_base == VM_GICD_IPA && vm.vgic.gicr_base == VM_GICR_IPA,
          "GIC at QEMU virt's addresses");
    CHECK(vm_forward_spi(&vm, 33) == 0 && phys_setup[33] && !phys_enabled[33],
          "SPI 33 passed through: set up, disabled until the guest enables it");
    CHECK(vm_forward_spi(&vm, 20) < 0 && vm_forward_spi(&vm, 32 + 64) < 0,
          "not a PPI, nor past the VM's SPIs");
    CHECK(vm_add_mmio(&vm, 0x1000, 0, NULL, NULL) < 0, "MMIO region needs a handler");
}

static void test_psci(void) {
    printf("\n[PSCI]\n");
    setup(3);
    vm_vcpu_t *v = &vm.vcpu[0];
    int stop;

#define CALL(fn, a1, a2, a3)                                                   \
    (v->st.gp.x[0] = (fn), v->st.gp.x[1] = (a1), v->st.gp.x[2] = (a2),         \
     v->st.gp.x[3] = (a3), vm_psci(&vm, v, &stop))

    CHECK(CALL(0x84000000, 0, 0, 0) == 0x10000, "PSCI_VERSION: 1.0");
    CHECK(CALL(0x8400000A, 0xC4000003, 0, 0) == 0, "FEATURES(CPU_ON SMC64): yes");
    CHECK(CALL(0x8400000A, 0x84000001, 0, 0) == PSCI_RET_NOT_SUPPORTED,
          "FEATURES(CPU_SUSPEND): no");
    CHECK(CALL(0x80000000, 0, 0, 0) == PSCI_RET_NOT_SUPPORTED,
          "SMCCC_VERSION: not supported (SMCCC 1.0, no workaround calls)");
    CHECK(CALL(0x84000006, 0, 0, 0) == 2, "MIGRATE_INFO_TYPE: no Trusted OS");

    CHECK(CALL(0xC4000004, 1, 0, 0) == 1, "AFFINITY_INFO(1): off");
    CHECK(CALL(0xC4000003, 0x100, 0x48000000, 0) == PSCI_RET_INVALID_PARAMS,
          "CPU_ON Aff1 = 1: no such vCPU");
    CHECK(CALL(0xC4000003, 3, 0x48000000, 0) == PSCI_RET_INVALID_PARAMS,
          "CPU_ON 3 of 3: no such vCPU");
    CHECK(CALL(0xC4000003, 1, 0x48000000, 0x1234) == 0, "CPU_ON 1");
    CHECK(vm.vcpu[1].power == VM_VCPU_ON_PENDING && vm.vcpu[1].on_entry == 0x48000000 &&
              vm.vcpu[1].on_context == 0x1234,
          "pending, with its entry point and context");
    CHECK(CALL(0xC4000004, 1, 0, 0) == 2, "AFFINITY_INFO(1): on, pending");
    CHECK(CALL(0xC4000003, 1, 0x48000000, 0) == PSCI_RET_ON_PENDING, "CPU_ON 1 again: pending");
    CHECK(CALL(0xC4000004, 1, 1, 0) == PSCI_RET_INVALID_PARAMS,
          "AFFINITY_INFO above level 0: invalid");
    CHECK(CALL(0x84000003, 0xFFFFFFFF00000002ULL, 0xFFFFFFFF48000000ULL, 0) == 0,
          "CPU_ON SMC32: upper argument bits ignored");
    CHECK(vm.vcpu[2].on_entry == 0x48000000, "SMC32 entry point is 32 bits");
    vm.vcpu[2].power = VM_VCPU_ON;
    CHECK(CALL(0xC4000003, 2, 0, 0) == PSCI_RET_ALREADY_ON, "CPU_ON a running vCPU");
    CHECK(CALL(0xC4000004, 2, 0, 0) == 0, "AFFINITY_INFO(2): on");

    vm.vcpu[0].power = VM_VCPU_ON;
    CALL(0x84000002, 0, 0, 0);
    CHECK(stop == 1 && vm.vcpu[0].power == VM_VCPU_OFF, "CPU_OFF stops the caller");
    CHECK(CALL(0xC4000002, 0, 0, 0) == PSCI_RET_NOT_SUPPORTED, "no SMC64 CPU_OFF");

    cur_cpu = 0;
    CALL(0x84000008, 0, 0, 0);
    CHECK(stop == 2 && vm.shutdown == VM_SHUTDOWN_OFF, "SYSTEM_OFF shuts the VM down");
    CHECK(sgis_to[2] == 1 && sgis_to[1] == 1,
          "and kicks the CPUs of the vCPUs that are on (1 pending, 2 on)");
    CALL(0x84000009, 0, 0, 0);
    CHECK(vm.shutdown == VM_SHUTDOWN_OFF, "the first reason sticks");
    CHECK(vm_vcpu_start(&vm, 7, 0, 0) == PSCI_RET_INVALID_PARAMS, "vm_vcpu_start: range checked");
}

static void test_id_regs(void) {
    printf("\n[ID registers]\n");
    uint64_t pfr0 = 0x1101000010111111ULL; /* SVE [35:32] = 1, AMU 1, ... */
    pfr0 |= 1ULL << 32 | 1ULL << 44 | 1ULL << 40;
    uint64_t s = vm_sanitize_id_reg(4, 0, pfr0);
    CHECK(((s >> 32) & 0xF) == 0 && ((s >> 44) & 0xF) == 0 && ((s >> 40) & 0xF) == 0,
          "PFR0: SVE, AMU, MPAM hidden");
    CHECK((s & 0xFFFFFFFF) == (pfr0 & 0xFFFFFFFF), "PFR0: EL0-3, FP, AdvSIMD, GIC as they are");
    CHECK(vm_sanitize_id_reg(4, 1, 0x0F000F00ULL) == 0, "PFR1: MTE and SME hidden");
    CHECK(vm_sanitize_id_reg(4, 1, 0x21ULL) == 0x21, "PFR1: BTI and SSBS kept");
    CHECK(vm_sanitize_id_reg(4, 4, ~0ULL) == 0 && vm_sanitize_id_reg(4, 5, ~0ULL) == 0,
          "ZFR0, SMFR0: zero");
    CHECK((vm_sanitize_id_reg(6, 1, 0xFF000FF0ULL)) == 0, "ISAR1: pointer authentication hidden");
    CHECK(vm_sanitize_id_reg(6, 1, 0x1ULL) == 0x1, "ISAR1: DPB kept");
    CHECK(vm_sanitize_id_reg(6, 2, 0xFF00ULL) == 0, "ISAR2: PAuth QARMA3 hidden");
    CHECK(((vm_sanitize_id_reg(5, 0, ~0ULL) >> 8) & 0xF) == 0 &&
              ((vm_sanitize_id_reg(5, 0, ~0ULL) >> 32) & 0xF) == 0,
          "DFR0: PMU and SPE hidden");
    CHECK((vm_sanitize_id_reg(5, 0, 0x6ULL)) == 0x6, "DFR0: DebugVer kept");
    CHECK(vm_sanitize_id_reg(7, 0, 0x1122) == 0x1122, "MMFR0 as it is");
}

static void test_run(void) {
    printf("\n[a vCPU's run loop]\n");
    setup(2);
    vm_forward_spi(&vm, 33);
    host_sysreg_read_hook = read_hook;
    host_sysreg_set("S3_0_C0_C4_0", 0x0000000100000011ULL); /* PFR0: SVE 1 */
    host_sysreg_set("mpidr_el1", 0x80000000);
    cur_cpu = 0;

    CHECK(vm_vcpu_start(&vm, 0, 0x48200000, 0x67E00000) == 0, "start vCPU 0");
    CHECK(vm_vcpu_start(&vm, 1, 0x48200000, 0) == 0, "start vCPU 1");
    vm.vcpu[1].power = VM_VCPU_ON; /* as if its CPU had reset it */
    vm.vcpu[0].st.fp.q[3] = 0xDEAD; /* the last life's FP state */

    step_fn s[] = {s_fp,          s_fp_use,   s_isar1, s_unknown_sysreg, s_cntp,
                   s_sgi,         s_timer_irq, s_uart_irq, s_waker, s_cpu_on};
    memcpy(script, s, sizeof(s));
    nsteps = (int)(sizeof(s) / sizeof(s[0]));
    run_script();
    int r = vm_vcpu_run(&vm, 0);
    vm_vcpu_t *v = &vm.vcpu[0];

    CHECK(r == VM_RUN_SHUTDOWN && vm.shutdown == VM_SHUTDOWN_OFF,
          "ran the script, then SYSTEM_OFF ended it");
    vcpu_state_t *e0 = &entry_seen[0];
    CHECK(e0->gp.pc == 0x48200000 && e0->gp.x[0] == 0x67E00000 && e0->gp.pstate == 0x3C5,
          "CPU_ON state: entry point, x0 = context, EL1h, interrupts masked");
    CHECK(e0->vmpidr_el2 == 0x80000000ULL && e0->hcr_el2 == vm.hcr &&
              e0->vttbr_el2 == vm.s2.vttbr_el2 && e0->vtcr_el2 == vm.s2.vtcr_el2,
          "MPIDR Aff0 = vCPU id; the VM's HCR and stage 2");
    CHECK(e0->fp.q[3] == 0, "registers of the last life cleared, FP included");
    CHECK((host_sysreg_get("cnthctl_el2") & 3) == CNTHCTL_EL1PCTEN,
          "EL1 reads the physical counter, cannot program the physical timer");
    CHECK(host_sysreg_get("cnthctl_el2") & (1u << 2),
          "event stream on: no WFE wait at EL2 can sleep through a lost event");

    CHECK(cptr_seen[0] & CPTR_TFP, "first entry: FP/SIMD traps (this CPU's registers are not its own)");
    CHECK(fp_restores == 1 && fp_saves == 0 && fp_owner[0] == v,
          "FP trap: its (zero) state loaded, nobody's to save");
    CHECK(entry_seen[1].gp.pc == pc_before[0], "and the FP instruction runs again");
    CHECK(!(cptr_seen[1] & CPTR_TFP), "no trap while it owns the registers");

    CHECK(entry_seen[2].gp.x[5] == 0x0000000000000011ULL,
          "MRS ID_AA64PFR0_EL1: SVE hidden from the guest");
    CHECK(entry_seen[2].gp.pc == pc_before[1] + 4, "stepped past the MRS");
    CHECK(v->stats.id_reads == 2, "two ID reads (one into XZR)");

    CHECK(entry_seen[4].gp.pc == 0x48100000 + 0x200 &&
              entry_seen[4].gp.elr_el1 == pc_before[3] &&
              entry_seen[4].sys.esr_el1 == (1ULL << 25) &&
              entry_seen[4].gp.spsr_el1 == 0x3C5 && entry_seen[4].gp.pstate == 0x3C5,
          "MRS HCR_EL2 from EL1: UNDEFINED at the guest's own vector (current EL, SPx)");
    CHECK(entry_seen[5].gp.x[7] == 0, "CNTP_CTL_EL0 reads as zero");

    CHECK((vm.vgic.cpu[1].private_irqs[3].state & VGIC_STATE_PENDING) && sgis_to[1] == 2,
          "ICC_SGI1R_EL1: SGI 3 pending on vCPU 1, its CPU kicked (and again at SYSTEM_OFF)");
    CHECK(v->stats.sgis_sent == 1, "counted");

    CHECK(v->stats.irqs == 3 && v->stats.vtimer_irqs == 1 && v->stats.fwd_irqs == 1,
          "physical interrupts: the timer, a kick, the UART");
    CHECK(host_sysreg_writes(ICC_EOIR1_EL1) == 3, "each EOIed (priority drop)");
    CHECK(host_sysreg_writes(ICC_DIR_EL1) == 1 && host_sysreg_get(ICC_DIR_EL1) == GIC_SGI_KICK,
          "only the kick deactivated here; the timer and UART by the guest (HW LRs)");
    CHECK((vm.vgic.cpu[0].private_irqs[27].state & VGIC_STATE_PENDING) &&
              vm.vgic.cpu[0].private_irqs[27].line_level,
          "virtual timer interrupt pending on vCPU 0 (the guest has not enabled it)");

    CHECK(vm.vgic.cpu[0].waker_sleep == 0, "GICR_WAKER write emulated (redistributor 0)");
    CHECK(vm.vcpu[1].power == VM_VCPU_ON && entry_seen[10].gp.x[0] == (uint64_t)PSCI_RET_ALREADY_ON,
          "guest CPU_ON of a running vCPU: ALREADY_ON in x0");
    CHECK(v->stats.exits == 11, "11 exits");

    /* A second vCPU on the same CPU takes the FP registers over */
    vm.shutdown = VM_RUNNING;
    vm.vcpu[1].st.fp.q[3] = 0xBEEF;
    step_fn s2[] = {s_fp};
    memcpy(script, s2, sizeof(s2));
    nsteps = 1;
    run_script();
    fp_saves = fp_restores = 0;
    vm_vcpu_run(&vm, 1);
    CHECK(fp_saves == 1 && v->st.fp.q[3] == 0xF00D && v->st.fp.fpcr == 0x3000000,
          "vCPU 1's FP trap saves vCPU 0's registers into vCPU 0");
    CHECK(fp_restores == 1 && live_fp.q[3] == 0xBEEF && fp_owner[0] == &vm.vcpu[1],
          "and loads vCPU 1's");

    /* An MMIO access nobody handles stops the VM with the details */
    setup(1);
    vm_vcpu_start(&vm, 0, 0x48200000, 0);
    step_fn s3[] = {s_bad_mmio};
    memcpy(script, s3, sizeof(s3));
    nsteps = 1;
    run_script();
    CHECK(vm_vcpu_run(&vm, 0) == VM_RUN_SHUTDOWN && vm.shutdown == VM_SHUTDOWN_ERROR,
          "unhandled MMIO: the VM stops");
    CHECK(vm.err.ipa == 0x0A000000 && vm.err.pc == 0x48201234 &&
              ((vm.err.esr >> 26) & 0x3F) == ESR_EC_DABT_LOW,
          "with the faulting IPA, PC and syndrome");
    host_sysreg_read_hook = NULL;
}

static void test_hw_spi_route(void) {
    printf("\n[a passed-through SPI follows the guest]\n");
    setup(2);
    vm.vcpu[1].pcpu = 17; /* CPU index 17: Aff1 1, Aff0 1 */
    vm_forward_spi(&vm, 33);
    qv_spin_lock(&vm.lock);
    vgic_mmio_write(&vm.vgic, VM_GICD_IPA + 0x6000 + 8 * 33, 1, 8); /* route to vCPU 1 */
    vgic_mmio_write(&vm.vgic, VM_GICD_IPA + 0x104, 1u << 1, 4);       /* enable */
    qv_spin_unlock(&vm.lock);
    CHECK(phys_enabled[33] && phys_route[33] == 0x101,
          "enabled, routed to the CPU vCPU 1 runs on (MPIDR 0x101)");
    vgic_mmio_write(&vm.vgic, VM_GICD_IPA + 0x184, 1u << 1, 4);
    CHECK(!phys_enabled[33], "the guest's disable disables it");
}

/* --- device tree --------------------------------------------------------- */

static uint32_t be32(const void *p) {
    const uint8_t *b = p;
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

static int str_is(const void *p, uint32_t len, const char *s) {
    return p && len == strlen(s) + 1 && memcmp(p, s, len) == 0;
}

static void test_fdt(void) {
    printf("\n[device tree for a Linux guest]\n");
    static uint8_t blob[8192];
    vm_fdt_cfg_t c = {
        .nr_cpus = 2, .mem_base = 0x48000000, .mem_size = 0x20000000,
        .gicd_base = 0x08000000, .gicr_base = 0x080A0000,
        .uart_base = 0x09000000, .uart_spi = 1, .bootargs = "console=ttyAMA0",
    };
    uint32_t len = 0;
    int n = vm_fdt_virt(blob, sizeof(blob), &c);
    CHECK(n > 0 && be32(blob) == FDT_MAGIC && be32(blob + 4) == (uint32_t)n,
          "a DTB: magic, total size");
    CHECK(be32(blob + 20) == 17 && be32(blob + 24) == 16, "version 17, compatible with 16");
    CHECK(be32(blob + 16) == 40 && be32(blob + 40) == 0 && be32(blob + 52) == 0,
          "an empty memory reservation map");
    CHECK((be32(blob + 8) & 3) == 0 && be32(blob + 12) == be32(blob + 8) + be32(blob + 36),
          "structure block aligned; strings right after it");

    const void *p = fdt_get_prop(blob, sizeof(blob), "/", "compatible", &len);
    CHECK(str_is(p, len, "linux,dummy-virt"), "/ compatible");
    p = fdt_get_prop(blob, sizeof(blob), "/", "#address-cells", &len);
    CHECK(p && len == 4 && be32(p) == 2, "/ #address-cells = 2");
    p = fdt_get_prop(blob, sizeof(blob), "/chosen", "bootargs", &len);
    CHECK(str_is(p, len, "console=ttyAMA0"), "/chosen bootargs");
    p = fdt_get_prop(blob, sizeof(blob), "/chosen", "stdout-path", &len);
    CHECK(str_is(p, len, "/pl011@9000000"), "/chosen stdout-path names the UART node");
    p = fdt_get_prop(blob, sizeof(blob), "/memory@48000000", "reg", &len);
    CHECK(p && len == 16 && be32((const uint8_t *)p + 4) == 0x48000000 &&
              be32((const uint8_t *)p + 12) == 0x20000000,
          "/memory reg: 512 MiB at 0x48000000");
    p = fdt_get_prop(blob, sizeof(blob), "/cpus/cpu@1", "reg", &len);
    CHECK(p && len == 4 && be32(p) == 1, "/cpus/cpu@1 reg = 1 (MPIDR Aff0)");
    p = fdt_get_prop(blob, sizeof(blob), "/cpus/cpu@1", "enable-method", &len);
    CHECK(str_is(p, len, "psci"), "cpu enable-method psci");
    CHECK(fdt_get_prop(blob, sizeof(blob), "/cpus/cpu@2", "reg", &len) == NULL, "no cpu@2");
    p = fdt_get_prop(blob, sizeof(blob), "/psci", "method", &len);
    CHECK(str_is(p, len, "hvc"), "/psci method hvc");
    p = fdt_get_prop(blob, sizeof(blob), "/psci", "compatible", &len);
    CHECK(p && len == sizeof("arm,psci-1.0\0arm,psci-0.2"), "/psci compatible: 1.0 and 0.2");
    p = fdt_get_prop(blob, sizeof(blob), "/intc@8000000", "reg", &len);
    CHECK(p && len == 32 && be32((const uint8_t *)p + 20) == 0x080A0000 &&
              be32((const uint8_t *)p + 28) == 2 * 0x20000,
          "/intc reg: distributor, then a redistributor for each vCPU");
    CHECK(fdt_get_prop(blob, sizeof(blob), "/intc@8000000", "interrupt-controller", &len) && len == 0,
          "interrupt-controller (empty)");
    p = fdt_get_prop(blob, sizeof(blob), "/timer", "interrupts", &len);
    CHECK(p && len == 48 && be32((const uint8_t *)p + 28) == 11,
          "/timer: the virtual timer is PPI 11 (INTID 27)");
    p = fdt_get_prop(blob, sizeof(blob), "/pl011@9000000", "interrupts", &len);
    CHECK(p && len == 12 && be32(p) == 0 && be32((const uint8_t *)p + 4) == 1,
          "/pl011 interrupt: SPI 1 (INTID 33)");
    p = fdt_get_prop(blob, sizeof(blob), "/pl011@9000000", "clocks", &len);
    CHECK(p && len == 8 && be32(p) == 2, "/pl011 clocks: the apb-pclk phandle");
    CHECK(fdt_get_prop(blob, sizeof(blob), "/apb-pclk", "phandle", &len) && be32(fdt_get_prop(blob, sizeof(blob), "/apb-pclk", "phandle", &len)) == 2,
          "/apb-pclk phandle 2");
    CHECK(fdt_get_prop(blob, sizeof(blob), "/nope", "reg", &len) == NULL &&
              fdt_get_prop(blob, sizeof(blob), "/cpus", "reg", &len) == NULL,
          "missing nodes and properties: NULL");

    /* "compatible" is used by five nodes, stored once */
    uint32_t so = be32(blob + 12), ss = be32(blob + 32), seen = 0;
    for (uint32_t i = 0; i < ss; i += (uint32_t)strlen((char *)blob + so + i) + 1)
        seen += strcmp((char *)blob + so + i, "compatible") == 0;
    CHECK(seen == 1, "property names stored once");

    CHECK(vm_fdt_virt(blob, 256, &c) < 0, "too small a buffer: -1, not an overrun");
    c.nr_cpus = 0;
    CHECK(vm_fdt_virt(blob, sizeof(blob), &c) < 0, "0 CPUs refused");

    fdt_t f;
    fdt_begin(&f, blob, sizeof(blob));
    fdt_begin_node(&f, "");
    CHECK(fdt_finish(&f) < 0, "an unclosed node: refused");
    fdt_begin(&f, blob, sizeof(blob));
    fdt_end_node(&f);
    CHECK(fdt_finish(&f) < 0, "closing a node never opened: refused");
    CHECK(fdt_get_prop("not a blob, not a blob, not a blob, not a blob", 46, "/", "x", &len) == NULL,
          "not a DTB: NULL");
}

int main(void) {
    printf("QuantaVirt AArch64 VM tests\n");
    test_init();
    test_psci();
    test_id_regs();
    test_run();
    test_hw_spi_route();
    test_fdt();
    return host_test_done("test_aarch64_vm");
}
