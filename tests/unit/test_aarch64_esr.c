/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - AArch64 VM-exit decoding (ESR_EL2), on the build host
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Feeds hand-built ESR_EL2 syndromes through
 * hypervisor/arch/aarch64/el2/el2_exit.c for every exception class it
 * handles: HVC and trapped SMC (PSCI and otherwise; who advances the PC),
 * WFI/WFE, MRS/MSR emulation, instruction and data aborts, FP traps,
 * unknown classes, IRQ/FIQ/SError exits, and the data-abort decoder used
 * for MMIO emulation (access size, sign extension, register width, XZR,
 * and every syndrome it must refuse).
 */

#include "aarch64_host.h"

#include "../../hypervisor/arch/aarch64/el2/el2_exit.c"

#define IL (1ULL << 25)

static uint64_t esr(uint32_t ec, uint32_t iss) {
    return ((uint64_t)ec << ESR_EC_SHIFT) | IL | iss;
}

/* ISS for a data abort with a valid syndrome */
static uint32_t dabt_iss(int sas, int sse, int srt, int sf, int wnr, int fsc) {
    return ESR_DABT_ISV | ((uint32_t)sas << ESR_DABT_SAS_SHIFT) |
           (sse ? ESR_DABT_SSE : 0) | ((uint32_t)srt << ESR_DABT_SRT_SHIFT) |
           (sf ? ESR_DABT_SF : 0) | (wnr ? ESR_DABT_WnR : 0) | (uint32_t)fsc;
}

/* ISS for MRS/MSR (EC 0x18) */
static uint32_t sys_iss(int op0, int op1, int crn, int crm, int op2, int rt,
                        int read) {
    return ((uint32_t)op0 << 20) | ((uint32_t)op2 << 17) | ((uint32_t)op1 << 14) |
           ((uint32_t)crn << 10) | ((uint32_t)rt << 5) | ((uint32_t)crm << 1) |
           (read ? 1u : 0u);
}

static vcpu_state_t vcpu;

static void reset_vcpu(uint64_t esr_val) {
    memset(&vcpu, 0, sizeof(vcpu));
    vcpu.gp.pc = 0x40001000;
    vcpu.esr_el2 = esr_val ? esr_val : IL; /* AArch64 guest: 32-bit instructions */
    vcpu.exit_reason = EL2_EXC_SYNC;
    vcpu.vpidr_el2 = 0x410FD083; /* Cortex-A72 */
    vcpu.vmpidr_el2 = 0x80000000;
}

static int run_sync(uint64_t esr_val) {
    vcpu.esr_el2 = esr_val ? esr_val : IL; /* AArch64 guest: 32-bit instructions */
    vcpu.exit_reason = EL2_EXC_SYNC;
    return el2_handle_exit(&vcpu);
}

static void test_names_and_skip(void) {
    printf("\n[exception class names, instruction length]\n");
    CHECK(strcmp(el2_ec_name(ESR_EC_HVC64), "HVC (AArch64)") == 0, "EC 0x16 named");
    CHECK(strcmp(el2_ec_name(ESR_EC_DABT_LOW), "Data abort (lower EL)") == 0,
          "EC 0x24 named");
    CHECK(strcmp(el2_ec_name(0x3F), "Reserved") == 0 &&
              strcmp(el2_ec_name(0x1000), "Reserved") == 0,
          "unnamed / out-of-range EC is \"Reserved\"");

    reset_vcpu(esr(ESR_EC_SYS64, 0));
    el2_skip_instr(&vcpu);
    CHECK(vcpu.gp.pc == 0x40001004, "IL=1: skip 4 bytes");
    vcpu.esr_el2 &= ~IL;
    el2_skip_instr(&vcpu);
    CHECK(vcpu.gp.pc == 0x40001006, "IL=0 (16-bit T32): skip 2 bytes");
}

static void test_hvc_smc(void) {
    printf("\n[HVC / SMC]\n");

    reset_vcpu(0);
    vcpu.gp.x[0] = 0x84000000; /* PSCI_VERSION */
    CHECK(run_sync(esr(ESR_EC_HVC64, 0)) == 0, "HVC #0 PSCI_VERSION handled in EL2");
    CHECK(vcpu.gp.x[0] == 0x10001, "returns PSCI 1.1");
    CHECK(vcpu.gp.pc == 0x40001000,
          "PC not moved: ELR_EL2 is already past the HVC");

    reset_vcpu(0);
    vcpu.gp.x[0] = 0x8400000A; /* PSCI_FEATURES */
    vcpu.gp.x[1] = 0xC4000003; /* CPU_ON */
    run_sync(esr(ESR_EC_HVC64, 0));
    CHECK(vcpu.gp.x[0] == 0, "PSCI_FEATURES(CPU_ON) = SUCCESS");
    vcpu.gp.x[0] = 0x8400000A;
    vcpu.gp.x[1] = 0xC4000001; /* CPU_SUSPEND: not implemented */
    run_sync(esr(ESR_EC_HVC64, 0));
    CHECK((int64_t)vcpu.gp.x[0] == -1, "PSCI_FEATURES(CPU_SUSPEND) = NOT_SUPPORTED");

    reset_vcpu(0);
    vcpu.gp.x[0] = 0x84001234;
    CHECK(run_sync(esr(ESR_EC_HVC64, 0)) == 0 && (int64_t)vcpu.gp.x[0] == -1,
          "unknown PSCI function: NOT_SUPPORTED, guest continues");

    reset_vcpu(0);
    vcpu.gp.x[0] = 0x84000002; /* CPU_OFF */
    CHECK(run_sync(esr(ESR_EC_HVC64, 0)) == 1, "PSCI_CPU_OFF goes to the host");
    CHECK(vcpu.power_state == VCPU_POWER_OFF && vcpu.exit_reason == EXIT_REASON_HVC &&
              vcpu.gp.pc == 0x40001000,
          "vCPU off, exit reason HVC, PC untouched");

    reset_vcpu(0);
    vcpu.gp.x[0] = 0x84000000;
    CHECK(run_sync(esr(ESR_EC_HVC64, 0x51)) == 1, "HVC #0x51 goes to the host");
    CHECK(vcpu.exit_reason == EXIT_REASON_HVC && vcpu.gp.x[0] == 0x84000000 &&
              vcpu.gp.pc == 0x40001000,
          "exit reason HVC, registers and PC untouched");

    reset_vcpu(0);
    vcpu.gp.x[0] = 0x84000000;
    CHECK(run_sync(esr(ESR_EC_SMC64, 0)) == 0 && vcpu.gp.x[0] == 0x10001,
          "trapped SMC PSCI_VERSION handled");
    CHECK(vcpu.gp.pc == 0x40001004, "PC stepped past the SMC (ELR was the SMC)");

    reset_vcpu(0);
    vcpu.gp.x[0] = 0x84000008; /* SYSTEM_OFF */
    CHECK(run_sync(esr(ESR_EC_SMC64, 0)) == 1 && vcpu.gp.pc == 0x40001004,
          "SMC SYSTEM_OFF to the host, already stepped past the SMC");

    reset_vcpu(0);
    vcpu.gp.x[0] = 0x82000001; /* SiP call */
    CHECK(run_sync(esr(ESR_EC_SMC64, 0)) == 1 && vcpu.exit_reason == EXIT_REASON_SMC &&
              vcpu.gp.pc == 0x40001000,
          "non-PSCI SMC to the host, PC still at the SMC");
}

static void test_wfx_sysreg(void) {
    printf("\n[WFI/WFE, MRS/MSR]\n");

    reset_vcpu(0);
    vcpu.pending_events = 1;
    CHECK(run_sync(esr(ESR_EC_WFx, 0)) == 0 && vcpu.gp.pc == 0x40001004,
          "WFI with an interrupt pending completes at once");
    reset_vcpu(0);
    CHECK(run_sync(esr(ESR_EC_WFx, 0)) == 1 && vcpu.exit_reason == EXIT_REASON_WFx &&
              vcpu.gp.pc == 0x40001000,
          "WFI with nothing pending goes to the host, PC at the WFI");
    reset_vcpu(0);
    vcpu.pending_events = 1;
    CHECK(run_sync(esr(ESR_EC_WFx, 1)) == 1, "WFE always goes to the host");

    reset_vcpu(0);
    CHECK(run_sync(esr(ESR_EC_SYS64, sys_iss(3, 0, 0, 0, 0, 5, 1))) == 0,
          "MRS x5, MIDR_EL1 emulated");
    CHECK(vcpu.gp.x[5] == 0x410FD083 && vcpu.gp.pc == 0x40001004,
          "x5 = virtual MIDR, PC stepped");

    reset_vcpu(0);
    vcpu.gp.x[30] = 77;
    run_sync(esr(ESR_EC_SYS64, sys_iss(3, 0, 0, 0, 5, 30, 1)));
    CHECK(vcpu.gp.x[30] == 0x80000000, "MRS x30, MPIDR_EL1 = virtual MPIDR");

    reset_vcpu(0);
    CHECK(run_sync(esr(ESR_EC_SYS64, sys_iss(3, 0, 0, 0, 5, 31, 1))) == 0 &&
              vcpu.gp.pc == 0x40001004,
          "MRS xzr, MPIDR_EL1: discarded, no out-of-bounds write to x[31]");

    host_sysreg_set("cntvct_el0", 123456789);
    reset_vcpu(0);
    run_sync(esr(ESR_EC_SYS64, sys_iss(3, 3, 14, 0, 2, 2, 1)));
    CHECK(vcpu.gp.x[2] == 123456789, "MRS x2, CNTVCT_EL0 reads the counter");

    reset_vcpu(0);
    CHECK(run_sync(esr(ESR_EC_SYS64, sys_iss(3, 0, 0, 4, 0, 1, 1))) == 1 &&
              vcpu.exit_reason == EXIT_REASON_SYSREG && vcpu.gp.pc == 0x40001000,
          "MRS of an ID register not emulated here: to the host, PC unmoved");
    reset_vcpu(0);
    CHECK(run_sync(esr(ESR_EC_SYS64, sys_iss(3, 0, 1, 0, 0, 1, 0))) == 1 &&
              vcpu.exit_reason == EXIT_REASON_SYSREG,
          "MSR SCTLR_EL1 (TVM trap) goes to the host");
}

static void test_aborts_and_others(void) {
    printf("\n[aborts, FP, unknown, asynchronous exits]\n");

    uint64_t ipa = 0x0000ABCDE1234567ULL & 0x000FFFFFFFFFFFFFULL;
    uint64_t hpfar = (ipa >> 12) << 4;

    CHECK(el2_fault_ipa(hpfar, 0xFFFF000000000567ULL) == ipa,
          "fault IPA = HPFAR_EL2.FIPA << 8 | FAR[11:0]");
    CHECK(el2_fault_ipa(hpfar | (1ULL << 63), 0x567) == ipa,
          "HPFAR_EL2.NS ignored");

    reset_vcpu(0);
    vcpu.hpfar_el2 = hpfar;
    vcpu.far_el2 = 0x567;
    CHECK(run_sync(esr(ESR_EC_DABT_LOW, dabt_iss(2, 0, 1, 0, 1, FSC_TRANS_L3))) == 1,
          "data abort goes to the host");
    CHECK(vcpu.exit_reason == EXIT_REASON_DATA_ABORT && vcpu.fault_ipa == ipa &&
              vcpu.gp.pc == 0x40001000,
          "exit DATA_ABORT, fault_ipa decoded, PC at the instruction");

    reset_vcpu(0);
    vcpu.hpfar_el2 = hpfar;
    vcpu.far_el2 = 0x567;
    CHECK(run_sync(esr(ESR_EC_IABT_LOW, FSC_PERM_L3)) == 1 &&
              vcpu.exit_reason == EXIT_REASON_INST_ABORT && vcpu.fault_ipa == ipa,
          "instruction abort: exit INST_ABORT, fault_ipa decoded");

    reset_vcpu(0);
    CHECK(run_sync(esr(ESR_EC_FP_ASIMD, 0)) == 1 && vcpu.exit_reason == EXIT_REASON_SYNC,
          "FP/SIMD trap goes to the host");
    reset_vcpu(0);
    CHECK(run_sync(esr(ESR_EC_UNKNOWN, 0)) == 1 && vcpu.exit_reason == EXIT_REASON_UNKNOWN,
          "EC 0 (unknown reason) goes to the host as UNKNOWN");
    reset_vcpu(0);
    CHECK(run_sync(esr(ESR_EC_BRK64, 0)) == 1 && vcpu.exit_reason == EXIT_REASON_UNKNOWN,
          "unhandled EC (BRK) goes to the host as UNKNOWN");

    reset_vcpu(0);
    vcpu.exit_reason = EL2_EXC_IRQ;
    CHECK(el2_handle_exit(&vcpu) == 1 && vcpu.exit_reason == EXIT_REASON_IRQ,
          "IRQ exit");
    vcpu.exit_reason = EL2_EXC_FIQ;
    CHECK(el2_handle_exit(&vcpu) == 1 && vcpu.exit_reason == EXIT_REASON_FIQ,
          "FIQ exit");
    vcpu.exit_reason = EL2_EXC_SERROR;
    CHECK(el2_handle_exit(&vcpu) == 1 && vcpu.exit_reason == EXIT_REASON_SERROR,
          "SError exit");
    vcpu.exit_reason = 9;
    CHECK(el2_handle_exit(&vcpu) == 1 && vcpu.exit_reason == EXIT_REASON_UNKNOWN,
          "out-of-range exception type");
}

static void test_mmio_decode(void) {
    printf("\n[data abort decoding for MMIO]\n");
    el2_mmio_t m;
    uint64_t hpfar = (0x09000000ULL >> 12) << 4;

    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(2, 0, 1, 0, 1, FSC_TRANS_L2)),
                          0x09000018, hpfar, &m) == 0,
          "STR w1, [x0, #0x18] decodes");
    CHECK(m.ipa == 0x09000018 && m.size == 4 && m.is_write && m.srt == 1 &&
              !m.sf && !m.sign_extend && m.fsc == FSC_TRANS_L2,
          "IPA, size 4, store, register 1, 32-bit");

    reset_vcpu(0);
    vcpu.gp.x[9] = 0x1122334455667788ULL;
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(1, 0, 9, 0, 1, FSC_TRANS_L3)), 0, 0, &m);
    CHECK(el2_mmio_store_value(&vcpu, &m) == 0x7788, "STRH stores the low 16 bits");
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(3, 0, 9, 1, 1, FSC_TRANS_L3)), 0, 0, &m);
    CHECK(el2_mmio_store_value(&vcpu, &m) == 0x1122334455667788ULL,
          "STR x9 stores all 64 bits");
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(2, 0, 31, 0, 1, FSC_TRANS_L3)), 0, 0, &m);
    CHECK(el2_mmio_store_value(&vcpu, &m) == 0, "STR wzr stores 0");

    reset_vcpu(0);
    vcpu.gp.x[3] = 0xDEAD;
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(0, 1, 3, 1, 0, FSC_TRANS_L3)), 0, 0, &m);
    el2_mmio_complete(&vcpu, &m, 0x80);
    CHECK(vcpu.gp.x[3] == 0xFFFFFFFFFFFFFF80ULL && vcpu.gp.pc == 0x40001004,
          "LDRSB x3: sign-extended to 64 bits, PC stepped");

    reset_vcpu(0);
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(1, 1, 4, 0, 0, FSC_TRANS_L3)), 0, 0, &m);
    el2_mmio_complete(&vcpu, &m, 0x12348001);
    CHECK(vcpu.gp.x[4] == 0x00000000FFFF8001ULL,
          "LDRSH w4: sign-extended to 32 bits, upper half zero");

    reset_vcpu(0);
    vcpu.gp.x[2] = ~0ULL;
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(0, 0, 2, 0, 0, FSC_TRANS_L3)), 0, 0, &m);
    el2_mmio_complete(&vcpu, &m, 0x1FF);
    CHECK(vcpu.gp.x[2] == 0xFF, "LDRB w2: zero-extended, only 8 bits");

    reset_vcpu(0);
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(3, 0, 7, 1, 0, FSC_TRANS_L3)), 0, 0, &m);
    el2_mmio_complete(&vcpu, &m, 0x8877665544332211ULL);
    CHECK(vcpu.gp.x[7] == 0x8877665544332211ULL, "LDR x7: all 64 bits");

    reset_vcpu(0);
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(2, 1, 6, 1, 0, FSC_TRANS_L3)), 0, 0, &m);
    el2_mmio_complete(&vcpu, &m, 0xFFFFFFFE);
    CHECK(vcpu.gp.x[6] == 0xFFFFFFFFFFFFFFFEULL, "LDRSW x6: sign-extended");

    reset_vcpu(0);
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(2, 0, 31, 0, 0, FSC_TRANS_L3)), 0, 0, &m);
    el2_mmio_complete(&vcpu, &m, 0x1234);
    CHECK(vcpu.gp.pc == 0x40001004, "LDR wzr: value dropped, PC stepped");

    reset_vcpu(0);
    vcpu.gp.x[1] = 5;
    el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(2, 0, 1, 0, 1, FSC_TRANS_L3)), 0, 0, &m);
    el2_mmio_complete(&vcpu, &m, 0x9999);
    CHECK(vcpu.gp.x[1] == 5, "completing a store leaves the register alone");

    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(2, 0, 1, 0, 1, FSC_PERM_L3)),
                          0, 0, &m) == 0,
          "permission fault (write to a read-only MMIO page) decodes");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, dabt_iss(2, 0, 1, 0, 1, FSC_ACCESS_L2)),
                          0, 0, &m) == 0,
          "access-flag fault decodes");

    uint32_t good = dabt_iss(2, 0, 1, 0, 1, FSC_TRANS_L3);
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, good & ~ESR_DABT_ISV), 0, 0, &m) < 0,
          "ISV=0 (e.g. LDP, writeback) refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, good | ESR_DABT_S1PTW), 0, 0, &m) < 0,
          "fault on the stage-1 walk refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, good | ESR_DABT_CM), 0, 0, &m) < 0,
          "cache maintenance refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, good | ESR_DABT_FnV), 0, 0, &m) < 0,
          "FAR not valid refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, good | ESR_DABT_EA), 0, 0, &m) < 0,
          "external abort refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, (good & ~0x3Fu) | FSC_ALIGN), 0, 0, &m) < 0,
          "alignment fault refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, (good & ~0x3Fu) | FSC_SYNC_EXT), 0, 0,
                          &m) < 0,
          "synchronous external abort refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_CUR, good), 0, 0, &m) < 0,
          "data abort at EL2 itself refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_IABT_LOW, good), 0, 0, &m) < 0,
          "instruction abort refused");
    CHECK(el2_decode_dabt(esr(ESR_EC_DABT_LOW, good), 0, 0, NULL) < 0,
          "NULL output refused");

    /* Every size x sign-extend x width, against a reference. */
    int bad = 0;
    for (int sas = 0; sas < 4; sas++) {
        for (int sse = 0; sse < 2; sse++) {
            for (int sf = 0; sf < 2; sf++) {
                uint64_t vals[] = {0, 0x7F, 0x80, 0xFFFF, 0x8000,
                                   0x7FFFFFFF, 0x80000000, ~0ULL,
                                   0x0123456789ABCDEFULL};
                for (unsigned v = 0; v < sizeof(vals) / sizeof(vals[0]); v++) {
                    int bits = 8 << sas;
                    uint64_t want = bits == 64 ? vals[v]
                                               : vals[v] & ((1ULL << bits) - 1);
                    if (sse && bits < 64 && (want >> (bits - 1)) & 1)
                        want |= ~0ULL << bits;
                    if (!sf)
                        want &= 0xFFFFFFFFULL;
                    reset_vcpu(0);
                    el2_decode_dabt(
                        esr(ESR_EC_DABT_LOW, dabt_iss(sas, sse, 10, sf, 0, FSC_TRANS_L3)),
                        0, 0, &m);
                    el2_mmio_complete(&vcpu, &m, vals[v]);
                    if (m.size != (1 << sas) || vcpu.gp.x[10] != want)
                        bad++;
                }
            }
        }
    }
    CHECK(bad == 0, "load results for all 4 sizes x SSE x SF x 9 values (%d wrong)",
          bad);
}

int main(void) {
    printf("QuantaVirt AArch64 ESR_EL2 exit-decoding tests\n");
    test_names_and_skip();
    test_hvc_smc();
    test_wfx_sysreg();
    test_aborts_and_others();
    test_mmio_decode();
    return host_test_done("test_aarch64_esr");
}
