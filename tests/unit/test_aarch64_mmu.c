/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - AArch64 EL2 MMU and secondary-CPU bring-up, on the build host
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Runs hypervisor/arch/aarch64/el2/el2_mmu.c and el2_smp.c: the identity
 * map the hypervisor turns its EL2 MMU on with (1 GiB and 2 MiB blocks,
 * memory types, rejected layouts), TCR_EL2 and SCTLR_EL2 as el2_mmu_enable
 * writes them, and PSCI CPU_ON: what it cleans to memory for a CPU that
 * starts with its MMU off, and the arguments it gives the firmware.
 */

#include "aarch64_host.h"

#include "../../hypervisor/arch/aarch64/el2/el2_mmu.c"
#include "../../hypervisor/arch/aarch64/el2/el2_smp.c"

/* --- el2_smp_entry.S stand-ins ------------------------------------------- */

static uint64_t smc_fn, smc_a1, smc_a2, smc_a3;
static int smc_calls;

int64_t el2_psci_smc(uint64_t fn, uint64_t a1, uint64_t a2, uint64_t a3) {
    smc_fn = fn;
    smc_a1 = a1;
    smc_a2 = a2;
    smc_a3 = a3;
    smc_calls++;
    return 0;
}

void el2_secondary_entry(void) {}

static void secondary_main(void *arg) { (void)arg; }

/* --- tests --------------------------------------------------------------- */

#define G (1ULL << 30)
#define M2 (1ULL << 21)

static void test_layout(void) {
    printf("\n[identity map: QEMU virt layout]\n");
    el2_mmu_t mmu;
    el2_mem_region_t r[] = {
        {0, G, EL2_MEM_DEVICE},                  /* GIC, UART, ... */
        {0x40000000ULL, 0x10000000ULL, EL2_MEM_NORMAL}, /* 256 MiB of RAM */
    };
    int lvl = 0;

    CHECK(el2_mmu_build(&mmu, r, 2, 2 /* 40-bit PA */) == 0, "build");
    uint64_t e = el2_mmu_lookup(&mmu, 0x09000000ULL, &lvl);
    CHECK(e && lvl == 1, "UART: in a 1 GiB block");
    CHECK(((e >> 2) & 7) == EL2_MAIR_IDX_DEVICE && (e & EL2_PTE_XN),
          "devices: Device-nGnRE, execute-never");
    CHECK((e & EL2_PTE_AF) && (e & EL2_PTE_AP1) && !(e & EL2_PTE_RO),
          "access flag set, read/write");
    e = el2_mmu_lookup(&mmu, 0x40200000ULL, &lvl);
    CHECK(e && lvl == 2, "RAM: 2 MiB blocks (256 MiB is not a whole GiB)");
    CHECK(((e >> 2) & 7) == EL2_MAIR_IDX_NORMAL && !(e & EL2_PTE_XN) &&
              (e & EL2_PTE_SH_INNER) == EL2_PTE_SH_INNER,
          "RAM: normal write-back, inner shareable, executable");
    CHECK((e & EL2_PTE_ADDR_MASK) == 0x40200000ULL, "identity: VA = PA");
    CHECK(el2_mmu_lookup(&mmu, 0x4FE00000ULL, &lvl) != 0, "last RAM block mapped");
    CHECK(el2_mmu_lookup(&mmu, 0x50000000ULL, &lvl) == 0, "past RAM: unmapped");
    CHECK(el2_mmu_lookup(&mmu, 1ULL << 39, &lvl) == 0, "past the 39-bit VA: nothing");
    CHECK(mmu.nr_l2 == 1, "one level-2 table");
    CHECK(mmu.ttbr0 == (uint64_t)(uintptr_t)mmu.l1 && mmu.mair == EL2_MAIR_VALUE,
          "TTBR0 and MAIR");
    CHECK((mmu.tcr & 0x3F) == 64 - EL2_MMU_VA_BITS, "TCR: T0SZ for 39 bits");
    CHECK(((mmu.tcr >> 16) & 7) == 2, "TCR: PS from PARange");
    CHECK(((mmu.tcr >> 8) & 3) == 1 && ((mmu.tcr >> 10) & 3) == 1 &&
              ((mmu.tcr >> 12) & 3) == 3,
          "TCR: table walks write-back, inner shareable");
    CHECK(((el2_mmu_tcr(9) >> 16) & 7) == 5, "TCR: PS capped at 48 bits");

    /* A full GiB of RAM is one block */
    el2_mem_region_t big[] = {{0x40000000ULL, G, EL2_MEM_NORMAL}};
    CHECK(el2_mmu_build(&mmu, big, 1, 2) == 0 && mmu.nr_l2 == 0, "1 GiB RAM: no level 2");
    CHECK(el2_mmu_lookup(&mmu, 0x7FFFF000ULL, &lvl) && lvl == 1, "a level-1 block");
}

static void test_rejects(void) {
    printf("\n[layouts it refuses]\n");
    el2_mmu_t mmu;
    el2_mem_region_t odd[] = {{0x40100000ULL, M2, EL2_MEM_NORMAL}};
    el2_mem_region_t size[] = {{0x40000000ULL, 0x1000, EL2_MEM_NORMAL}};
    el2_mem_region_t high[] = {{(1ULL << 39) - M2, 2 * M2, EL2_MEM_NORMAL}};
    el2_mem_region_t over[] = {{0, G, EL2_MEM_DEVICE}, {0x20000000ULL, M2, EL2_MEM_NORMAL}};
    el2_mem_region_t over2[] = {{0x40000000ULL, 4 * M2, EL2_MEM_NORMAL},
                                {0x40200000ULL, M2, EL2_MEM_DEVICE}};
    el2_mem_region_t type[] = {{0x40000000ULL, M2, 7}};
    el2_mem_region_t empty[] = {{0x40000000ULL, 0, EL2_MEM_NORMAL}};

    CHECK(el2_mmu_build(&mmu, odd, 1, 2) < 0, "base not 2 MiB aligned");
    CHECK(el2_mmu_build(&mmu, size, 1, 2) < 0, "size not a multiple of 2 MiB");
    CHECK(el2_mmu_build(&mmu, high, 1, 2) < 0, "past the 39-bit VA");
    CHECK(el2_mmu_build(&mmu, over, 2, 2) < 0, "2 MiB inside a 1 GiB block");
    CHECK(el2_mmu_build(&mmu, over2, 2, 2) < 0, "overlapping 2 MiB blocks");
    CHECK(el2_mmu_build(&mmu, type, 1, 2) < 0, "unknown memory type");
    CHECK(el2_mmu_build(&mmu, empty, 1, 2) < 0, "empty region");
    CHECK(el2_mmu_build(NULL, odd, 1, 2) < 0, "no context");

    /* More level-2 tables than it has room for */
    el2_mem_region_t many[EL2_MMU_MAX_L2 + 1];
    for (int i = 0; i <= EL2_MMU_MAX_L2; i++) {
        many[i].base = (uint64_t)(i + 1) * G;
        many[i].size = M2;
        many[i].type = EL2_MEM_NORMAL;
    }
    CHECK(el2_mmu_build(&mmu, many, EL2_MMU_MAX_L2, 2) == 0, "EL2_MMU_MAX_L2 tables fit");
    CHECK(el2_mmu_build(&mmu, many, EL2_MMU_MAX_L2 + 1, 2) < 0, "one more does not");
}

static void test_enable(void) {
    printf("\n[turning it on]\n");
    el2_mmu_t mmu;
    el2_mem_region_t r[] = {{0x40000000ULL, G, EL2_MEM_NORMAL}};

    host_log_reset();
    host_sysreg_set("sctlr_el2", SCTLR_EL2_A | SCTLR_EL2_WXN | SCTLR_EL2_EE);
    CHECK(el2_mmu_build(&mmu, r, 1, 2) == 0, "build");
    CHECK(!el2_mmu_is_on(), "off before");
    el2_mmu_enable(&mmu);
    uint64_t sctlr = host_sysreg_get("sctlr_el2");
    CHECK(el2_mmu_is_on() && (sctlr & SCTLR_EL2_C) && (sctlr & SCTLR_EL2_I),
          "MMU, data and instruction caches on");
    CHECK(!(sctlr & (SCTLR_EL2_A | SCTLR_EL2_WXN | SCTLR_EL2_EE)),
          "alignment checks, WXN and big-endian off");
    CHECK((sctlr & SCTLR_EL2_RES1) == SCTLR_EL2_RES1, "RES1 bits set");
    CHECK(host_sysreg_get("ttbr0_el2") == mmu.ttbr0 &&
              host_sysreg_get("tcr_el2") == mmu.tcr &&
              host_sysreg_get("mair_el2") == mmu.mair,
          "translation registers loaded");
    CHECK(host_tlbi_seen("alle2", 0, 1, 0), "EL2 TLB invalidated first");
    CHECK(host_cache_covered("ic", 0, 0), "and the instruction cache");
    host_sysreg_set("sctlr_el2", 0);
}

static void test_cpu_on(void) {
    printf("\n[secondary CPU bring-up: PSCI CPU_ON]\n");
    el2_mmu_t mmu;
    el2_mem_region_t r[] = {{0x40000000ULL, G, EL2_MEM_NORMAL}};
    static el2_cpu_boot_t boot;
    static uint8_t stack[16384] __attribute__((aligned(16)));
    int marker = 0;

    CHECK(el2_mmu_build(&mmu, r, 1, 2) == 0, "build");
    el2_cpu_boot_init(&boot, &mmu, (uint64_t)(uintptr_t)(stack + sizeof(stack)),
                      secondary_main, &marker);
    CHECK(boot.ttbr0 == mmu.ttbr0 && boot.tcr == mmu.tcr && boot.mair == mmu.mair,
          "boot block carries the boot CPU's tables");
    CHECK(boot.fn == secondary_main && boot.arg == &marker, "and what to run");

    host_log_reset();
    smc_calls = 0;
    CHECK(el2_cpu_on(0x80000103ULL /* U-bit clear, MT clear, Aff1 1, Aff0 3 */,
                     &boot, sizeof(stack)) == 0,
          "CPU_ON returns the firmware's answer");
    CHECK(smc_calls == 1 && smc_fn == 0xC4000003ULL, "one SMC: CPU_ON (SMC64)");
    CHECK(smc_a1 == 0x103ULL, "target: affinity fields only");
    CHECK(smc_a2 == (uint64_t)(uintptr_t)el2_secondary_entry &&
              smc_a3 == (uint64_t)(uintptr_t)&boot,
          "entry el2_secondary_entry, context the boot block (physical)");
    CHECK(host_cache_covered("clean", (uint64_t)(uintptr_t)&boot, sizeof(boot)),
          "boot block cleaned to memory (read with the MMU off)");
    CHECK(host_cache_covered("civac", (uint64_t)(uintptr_t)stack, sizeof(stack)),
          "stack cleaned and invalidated (written with the MMU off)");

    host_sysreg_set("mpidr_el1", 0x80000102ULL);
    CHECK(el2_cpu_index() == 18, "CPU index: Aff1 * 16 + Aff0 (QEMU virt)");
    host_sysreg_set("mpidr_el1", 0x80000000ULL);
    CHECK(el2_cpu_index() == 0, "boot CPU: 0");
}

int main(void) {
    test_layout();
    test_rejects();
    test_enable();
    test_cpu_on();
    return host_test_done("test_aarch64_mmu");
}
