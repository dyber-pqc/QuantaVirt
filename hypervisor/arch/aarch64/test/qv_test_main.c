/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 boot test
 * File: hypervisor/arch/aarch64/test/qv_test_main.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Runs the AArch64 hypervisor code for real, at EL2 under QEMU
 * (-M virt,virtualization=on,gic-version=3; scripts/testing/
 * aarch64-boot-test.sh):
 *
 *   el2_init, gic_init/gic_hyp_init     EL2 and the GICv3 virtual interface
 *   stage2 (s2_*)                        the guest's IPA space: page and
 *                                        2 MiB block mappings, a read-only
 *                                        page made writable on a fault
 *   el2_vcpu_run (el2_entry.S)           world switch into an EL1 guest
 *   el2_handle_exit (el2_exit.c)         HVC and trapped-SMC PSCI, data
 *                                        aborts decoded for MMIO emulation
 *   vm (vm/vm.c), qv_test_fp.c           two vCPUs time-sharing this CPU,
 *                                        FP/SIMD registers switched lazily
 *   vgic                                 a virtual distributor the guest
 *                                        programs over trapped MMIO, and
 *                                        a virtual SPI delivered through a
 *                                        list register and completed by
 *                                        the guest
 *
 * The guest (guest.S) reports each step with "hvc #1"; this file checks
 * what it saw and prints one line per check, then QV_TEST_PASS_MARKER or
 * QV_TEST_FAIL_MARKER, then powers the machine off (PSCI SYSTEM_OFF by
 * SMC, which QEMU implements for EL2 when there is no EL3).
 *
 * The hypervisor turns its EL2 MMU on first (el2_mmu.c: an identity map,
 * RAM write-back cacheable, devices Device-nGnRE), as it must on hardware,
 * and cleans what it writes for the guest to memory: the guest runs with
 * its own MMU off, so it reads memory, not the hypervisor's caches.
 * ===========================================================================
 */

#include <stddef.h>
#include <stdint.h>

#include "../el2/el2.h"
#include "../el2/el2_mmu.h"
#include "../gic/gic.h"
#include "../include/aarch64_hw.h"
#include "../stage2/stage2.h"
#include "qv_test.h"

/* ===========================================================================
 * Console (PL011 at 0x09000000, set up by QEMU)
 * ===========================================================================
 */

#define UART_BASE 0x09000000ULL
#define UART_DR 0x00
#define UART_FR 0x18
#define UART_FR_TXFF (1u << 5)

static void uart_putc(char c) {
    while (mmio_read32(UART_BASE + UART_FR) & UART_FR_TXFF) {
    }
    mmio_write32(UART_BASE + UART_DR, (uint32_t)(uint8_t)c);
}

void puts_(const char *s) {
    while (*s) {
        if (*s == '\n')
            uart_putc('\r');
        uart_putc(*s++);
    }
}

void puthex(uint64_t v) {
    puts_("0x");
    for (int i = 60; i >= 0; i -= 4) {
        uart_putc("0123456789abcdef"[(v >> i) & 0xF]);
    }
}

static void putdec(uint32_t v) {
    char buf[11];
    int i = 0;
    do {
        buf[i++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (i)
        uart_putc(buf[--i]);
}

static __attribute__((noreturn)) void system_off(void) {
    register uint64_t x0 __asm__("x0") = 0x84000008; /* PSCI SYSTEM_OFF */
    __asm__ volatile("smc #0" : "+r"(x0)::"memory");
    for (;;) {
        __asm__ volatile("wfe");
    }
}

/* ===========================================================================
 * What the AArch64 code links against: memory, panic, libc bits
 * ===========================================================================
 */

#define POOL_PAGES 512
static uint8_t pool[POOL_PAGES][4096] __attribute__((aligned(4096)));
static uint32_t pool_next;

/* Bump allocation from a zeroed pool: the test never needs memory back. */
void *alloc_pages(size_t size, size_t align) {
    uint32_t pages = (uint32_t)((size + 4095) / 4096);
    uintptr_t amask = (align > 4096 ? align : 4096) - 1;
    uint32_t first = pool_next;

    /* aligned by address: the pool itself is only page-aligned */
    while (first < POOL_PAGES && ((uintptr_t)pool[first] & amask))
        first++;
    if (pages == 0 || first + pages > POOL_PAGES) {
        return NULL;
    }
    pool_next = first + pages;
    return pool[first];
}

void free_pages_impl(void *ptr) { (void)ptr; }
void *page_alloc(void) { return alloc_pages(4096, 4096); }
void page_free(void *page) { (void)page; }
void *kmalloc(size_t size) { return alloc_pages(size, 4096); }
void kfree(void *ptr) { (void)ptr; }
uint64_t virt_to_phys_impl(void *virt) { return (uint64_t)(uintptr_t)virt; }
void *phys_to_virt_impl(uint64_t phys) { return (void *)(uintptr_t)phys; }

/* gcc and clang may turn loops and struct copies into these calls. */
void *memset(void *dst, int c, size_t n) {
    uint8_t *d = dst;
    while (n--)
        *d++ = (uint8_t)c;
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n--)
        *d++ = *s++;
    return dst;
}

void el2_hyp_panic(uint64_t type, uint64_t esr, uint64_t elr, uint64_t far) {
    puts_("\nEL2 exception (hypervisor bug): type ");
    puthex(type);
    puts_(" ESR ");
    puthex(esr);
    puts_(" ELR ");
    puthex(elr);
    puts_(" FAR ");
    puthex(far);
    puts_("\n" QV_TEST_FAIL_MARKER "\n");
    system_off();
}

/* ===========================================================================
 * Checks
 * ===========================================================================
 */

static int failures;
static int checks;

void check(int ok, const char *what) {
    checks++;
    if (!ok)
        failures++;
    puts_(ok ? "  ok    " : "  FAIL  ");
    puts_(what);
    puts_("\n");
}

void check_val(int ok, const char *what, uint64_t got) {
    check(ok, what);
    if (!ok) {
        puts_("        got ");
        puthex(got);
        puts_("\n");
    }
}

/* ===========================================================================
 * The VM
 * ===========================================================================
 */

extern char __guest_start[], __guest_end[], __guest_block[];
extern char __image_start[], __image_end[];
extern char guest_entry[];

static s2_context_t s2;
static vcpu_state_t vcpu;
static vgic_t vg;
static uint8_t *ro_page;

static uint32_t uart_bytes;    /* forwarded from the guest's UART */
static uint64_t testdev_echo;  /* last TESTDEV_ECHO write */
static int ro_faults;          /* permission faults on the RO page */
static int gicd_accesses;      /* trapped virtual distributor accesses */

#define S2_GUEST_CODE ((S2_NORMAL_MEMORY & ~S2_XN_MASK) | S2_XN_EXEC)

static int vm_setup(void) {
    if (s2_init(&s2, 1, 40) < 0)
        return -1;

    /* guest.S at IPA 0x40000000, wherever it is physically */
    uint64_t pa = virt_to_phys_impl(__guest_start);
    uint64_t size = (uint64_t)(__guest_end - __guest_start);
    for (uint64_t off = 0; off < size; off += 4096) {
        if (s2_map_page(&s2, GUEST_CODE_IPA + off, pa + off, S2_GUEST_CODE) < 0)
            return -1;
    }

    ro_page = page_alloc();
    if (!ro_page ||
        s2_map_page(&s2, GUEST_RO_IPA, virt_to_phys_impl(ro_page), S2_NORMAL_RO) < 0)
        return -1;

    if (s2_map_block_2m(&s2, GUEST_BLOCK_IPA, virt_to_phys_impl(__guest_block),
                        S2_NORMAL_MEMORY) < 0)
        return -1;
    *(volatile uint64_t *)(__guest_block + BLOCK_OFFSET) = BLOCK_MAGIC;
    *(volatile uint64_t *)(__guest_block + BLOCK_OFFSET + 8) = 0;
    /* The guest's MMU is off: it reads memory, so push these out. */
    dcache_clean_inval_poc(__guest_block + BLOCK_OFFSET, 16);
    dcache_clean_inval_poc(ro_page, 4096);

    if (vgic_create(&vg, 3, 1, 64) < 0)
        return -1;

    vcpu_init(&vcpu, 1);
    vcpu.vttbr_el2 = s2.vttbr_el2;
    vcpu.vtcr_el2 = s2.vtcr_el2;
    vcpu_set_entry(&vcpu, GUEST_CODE_IPA + (uint64_t)(guest_entry - __guest_start), 0);
    return 0;
}

/* A trapped load or store to one of the emulated devices. */
static int emulate_mmio(void) {
    el2_mmio_t m;

    if (el2_decode_dabt(vcpu.esr_el2, vcpu.far_el2, vcpu.hpfar_el2, &m) < 0) {
        return -1;
    }

    uint64_t val = 0;
    uint64_t wval = m.is_write ? el2_mmio_store_value(&vcpu, &m) : 0;

    if (m.ipa >= GUEST_GICD_IPA && m.ipa < GUEST_GICD_IPA + 0x10000) {
        gicd_accesses++;
        int rc = m.is_write ? vgic_mmio_write(&vg, m.ipa, wval, m.size)
                            : vgic_mmio_read(&vg, m.ipa, &val, m.size);
        if (rc < 0)
            return -1;
    } else if (m.ipa >= GUEST_UART_IPA && m.ipa < GUEST_UART_IPA + 0x1000) {
        if (m.is_write && m.ipa == GUEST_UART_IPA + UART_DR) {
            if ((char)wval == '\n')
                uart_putc('\r');
            uart_putc((char)wval);
            uart_bytes++;
        }
        /* reads: UARTFR and everything else 0 (never full) */
    } else if (m.ipa >= GUEST_TESTDEV_IPA && m.ipa < GUEST_TESTDEV_IPA + 0x1000) {
        uint64_t off = m.ipa - GUEST_TESTDEV_IPA;
        if (!m.is_write && off == TESTDEV_MAGIC)
            val = TESTDEV_MAGIC_VALUE;
        else if (!m.is_write && off == TESTDEV_NEG16)
            val = TESTDEV_NEG16_VALUE;
        else if (m.is_write && off == TESTDEV_ECHO)
            testdev_echo = wval;
    } else {
        return -1;
    }

    el2_mmio_complete(&vcpu, &m, val);
    return 0;
}

static int handle_data_abort(void) {
    uint32_t dfsc = (uint32_t)(vcpu.esr_el2 & 0x3F);

    if ((vcpu.fault_ipa & ~0xFFFULL) == GUEST_RO_IPA) {
        /* Permission fault (0b0011xx) on a write: allow it and let the
         * store run again (no step). */
        if ((dfsc & 0x3C) != 0x0C || !(vcpu.esr_el2 & (1u << 6)))
            return -1;
        ro_faults++;
        return s2_unprotect(&s2, GUEST_RO_IPA, 4096);
    }

    return emulate_mmio();
}

/* A "hvc #1" report from the guest. 1 = done, 0 = continue, -1 = fail. */
static int handle_report(void) {
    uint64_t step = vcpu.gp.x[0], x1 = vcpu.gp.x[1], x2 = vcpu.gp.x[2];
    vgic_irq_t *spi = &vg.spis[TEST_SPI - 32];

    switch (step) {
    case STEP_PSCI_HVC:
        check_val(x1 == 0x00010001, "HVC PSCI_VERSION returns 1.1", x1);
        check(x2 == 0x55, "HVC: guest resumes at the next instruction (no step)");
        break;
    case STEP_PSCI_SMC:
        check_val(x1 == 0x00010001, "trapped SMC PSCI_VERSION returns 1.1", x1);
        check(x2 == 0x66, "SMC: host stepped past the SMC exactly once");
        break;
    case STEP_UART:
        check_val(uart_bytes == 47, "virtual UART: all 47 bytes forwarded", uart_bytes);
        break;
    case STEP_MMIO:
        check_val(x1 == TESTDEV_MAGIC_VALUE, "MMIO 32-bit load emulated", x1);
        check_val(x2 == 0xFFFFFFFFFFFF8001ULL, "MMIO LDRSH into Xn sign-extended", x2);
        check_val(testdev_echo == TESTDEV_ECHO_VALUE, "MMIO 32-bit store emulated",
                  testdev_echo);
        break;
    case STEP_RO:
        dcache_inval_poc(ro_page + RO_OFFSET, 8); /* the guest wrote memory */
        check_val(ro_faults == 1, "write to a stage-2 read-only page faulted once",
                  (uint64_t)ro_faults);
        check_val(x1 == RO_VALUE && *(volatile uint64_t *)(ro_page + RO_OFFSET) == RO_VALUE,
                  "made writable, the store retried and landed", x1);
        break;
    case STEP_BLOCK:
        dcache_inval_poc(__guest_block + BLOCK_OFFSET + 8, 8);
        check_val(x1 == BLOCK_MAGIC, "2 MiB block: guest reads the host's value", x1);
        check(*(volatile uint64_t *)(__guest_block + BLOCK_OFFSET + 8) == ~BLOCK_MAGIC,
              "2 MiB block: guest's store reached the backing memory");
        break;
    case STEP_IRQ_READY:
        check(vg.enabled && spi->enabled && spi->config == 1 &&
                  spi->priority == TEST_SPI_PRIO,
              "guest configured the virtual distributor over trapped MMIO");
        check_val(gicd_accesses == 4, "4 distributor accesses trapped",
                  (uint64_t)gicd_accesses);
        vgic_inject_spi(&vg, TEST_SPI, true);
        break;
    case STEP_IRQ_DONE:
        check_val(x2 == 1, "guest took the virtual IRQ", x2);
        check_val(x1 == TEST_SPI, "ICC_IAR1_EL1 returned SPI 40", x1);
        check(spi->state == 0 && spi->lr == -1,
              "guest EOI completed it; the list register was released");
        break;
    case STEP_DONE:
        return 1;
    case STEP_GUEST_EXCEPTION:
        puts_("  guest took an unexpected exception: ESR_EL1 ");
        puthex(x1);
        puts_(" ELR_EL1 ");
        puthex(x2);
        puts_("\n");
        return -1;
    default:
        puts_("  unknown report ");
        puthex(step);
        puts_("\n");
        return -1;
    }
    return 0;
}

static int run_guest(void) {
    for (int exits = 0; exits < 10000; exits++) {
        vgic_sync_to_lrs(&vg, 0);
        el2_vcpu_run(&vcpu);
        vgic_sync_from_lrs(&vg, 0);

        if (el2_handle_exit(&vcpu) == 0) {
            continue; /* handled at EL2 (PSCI, sysreg emulation) */
        }

        int rc;
        uint32_t ec = (uint32_t)(vcpu.esr_el2 >> 26) & 0x3F;
        switch (vcpu.exit_reason) {
        case EXIT_REASON_HVC:
            rc = ((vcpu.esr_el2 & 0xFFFF) == 1) ? handle_report() : -1;
            break;
        case EXIT_REASON_DATA_ABORT:
            rc = handle_data_abort();
            break;
        default:
            rc = -1;
            break;
        }

        if (rc == 1) {
            return 0;
        }
        if (rc < 0) {
            puts_("  unhandled exit: reason ");
            puthex(vcpu.exit_reason);
            puts_(" EC ");
            puts_(el2_ec_name(ec));
            puts_(" ESR ");
            puthex(vcpu.esr_el2);
            puts_(" PC ");
            puthex(vcpu.gp.pc);
            puts_(" IPA ");
            puthex(vcpu.fault_ipa);
            puts_("\n");
            return -1;
        }
    }
    puts_("  guest did not finish in 10000 exits\n");
    return -1;
}

/* RAM as QEMU gives it to this image (-m 256M in aarch64-boot-test.sh) */
#define QV_RAM_BASE 0x40000000ULL
#define QV_RAM_SIZE 0x10000000ULL

static el2_mmu_t mmu;

static int mmu_on(void) {
    const el2_mem_region_t map[] = {
        {0, 0x40000000ULL, EL2_MEM_DEVICE},          /* GIC, UART, PCIe... */
        {QV_RAM_BASE, QV_RAM_SIZE, EL2_MEM_NORMAL},
    };
    int level = 0;

    if (el2_mmu_build(&mmu, map, 2, (uint8_t)(read_sysreg(id_aa64mmfr0_el1) & 0xF)) < 0)
        return -1;
    /* Everything this image wrote so far (.bss, the stack, the tables)
     * went to memory; drop any stale cache lines before reading it
     * through the caches. */
    dcache_inval_poc(__image_start, (uint64_t)(__image_end - __image_start));
    el2_mmu_enable(&mmu);

    if (!el2_mmu_is_on())
        return -1;
    /* A spot check of the map: RAM normal (attr 1), the UART device (0). */
    uint64_t ram = el2_mmu_lookup(&mmu, (uint64_t)(uintptr_t)&mmu, &level);
    uint64_t uart = el2_mmu_lookup(&mmu, UART_BASE, &level);
    if (((ram >> 2) & 7) != EL2_MAIR_IDX_NORMAL || ((uart >> 2) & 7) != EL2_MAIR_IDX_DEVICE)
        return -1;
    return 0;
}

void qv_test_main(void) {
    puts_("\nQuantaVirt AArch64 boot test (EL2, QEMU virt)\n");

    check(el2_init() == 0, "el2_init: running at EL2, EL2 registers set up");
    check(mmu_on() == 0, "EL2 MMU on: identity map, RAM cacheable, devices Device-nGnRE");
    check(gic_init() == 0, "gic_init: GICv3 with system registers");
    gic_hyp_init();
    check(gic_get_num_lrs() >= 1, "ICH_VTR_EL2 reports list registers");
    check(vm_setup() == 0, "stage-2 tables, vGIC and vCPU set up");

    if (failures == 0) {
        check(run_guest() == 0, "guest ran to completion");
        qv_test_fp();
    }

    if (*(volatile uint32_t *)(uintptr_t)QV_SMMU_FLAG_ADDR == QV_SMMU_FLAG_VALUE) {
        qv_test_smmu();
    }

    puts_("\n");
    puts_(failures == 0 ? QV_TEST_PASS_MARKER : QV_TEST_FAIL_MARKER);
    puts_(" (");
    putdec((uint32_t)checks);
    puts_(" checks, ");
    putdec((uint32_t)failures);
    puts_(" failed)\n");
    system_off();
}
