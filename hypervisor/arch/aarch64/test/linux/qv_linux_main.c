/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Linux guest runner
 * File: hypervisor/arch/aarch64/test/linux/qv_linux_main.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Boots an unmodified arm64 Linux kernel as a guest of the hypervisor, at
 * EL2 under QEMU (-M virt,virtualization=on,gic-version=3 -smp N; scripts/
 * testing/aarch64-linux-boot-test.sh):
 *
 *   - every physical CPU is brought up (PSCI CPU_ON to the firmware) and
 *     runs one vCPU, pinned (vm_pcpu_loop);
 *   - the guest gets 512 MiB of RAM (identity: IPA = PA), a virtual GICv3
 *     (distributor + a redistributor per vCPU, emulated), its virtual
 *     timer (PPI 27, forwarded), the PL011 passed through (MMIO mapped,
 *     SPI 33 forwarded), PSCI by HVC, and a device tree built here;
 *   - the kernel Image is the one QEMU's loader put at KERNEL_IPA.
 *
 * The guest's /init (test/linux/init.c) prints its own verdict and powers
 * the VM off; this file then prints what each vCPU did and its own
 * verdict (QV_LINUX_PASS / QV_LINUX_FAIL), and powers the machine off.
 * ===========================================================================
 */

#include <stddef.h>
#include <stdint.h>

#include "../../el2/el2.h"
#include "../../el2/el2_mmu.h"
#include "../../el2/el2_smp.h"
#include "../../gic/gic.h"
#include "../../include/aarch64_hw.h"
#include "../../stage2/stage2.h"
#include "../../vm/fdt.h"
#include "../../vm/vm.h"

#define QV_LINUX_PASS "QV-AARCH64-LINUX-HV: PASS"
#define QV_LINUX_FAIL "QV-AARCH64-LINUX-HV: FAIL"

#define UART_BASE 0x09000000ULL
#define UART_SPI 1 /* INTID 33 */

#define HOST_RAM_BASE 0x40000000ULL
#define HOST_RAM_SIZE 0x40000000ULL /* -m 1G */
#define GUEST_RAM 0x48000000ULL
#define GUEST_RAM_SIZE 0x20000000ULL
#define KERNEL_IPA (GUEST_RAM + 0x200000ULL) /* 2 MiB aligned (text_offset 0) */
#define DTB_IPA (GUEST_RAM + GUEST_RAM_SIZE - 0x200000ULL)
#define DTB_MAX 0x10000

#define MAX_CPUS 8
#define STACK_SIZE 0x8000

#define BOOTARGS "console=ttyAMA0 earlycon=pl011,0x9000000 rdinit=/init panic=-1"

/* ===========================================================================
 * Console: the PL011 the guest also drives (the hypervisor prints before
 * the guest starts and after it stops)
 * ===========================================================================
 */

#define UART_DR 0x00
#define UART_FR 0x18
#define UART_FR_TXFF (1u << 5)

static void uart_putc(char c) {
    while (mmio_read32(UART_BASE + UART_FR) & UART_FR_TXFF) {
    }
    mmio_write32(UART_BASE + UART_DR, (uint32_t)(uint8_t)c);
}

static void puts_(const char *s) {
    while (*s) {
        if (*s == '\n')
            uart_putc('\r');
        uart_putc(*s++);
    }
}

static void puthex(uint64_t v) {
    puts_("0x");
    for (int i = 60; i >= 0; i -= 4)
        uart_putc("0123456789abcdef"[(v >> i) & 0xF]);
}

static void putdec(uint64_t v) {
    char buf[21];
    int i = 0;
    do {
        buf[i++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (i)
        uart_putc(buf[--i]);
}

/* ===========================================================================
 * What the AArch64 code links against
 * ===========================================================================
 */

#define POOL_PAGES 1024
static uint8_t pool[POOL_PAGES][4096] __attribute__((aligned(4096)));
static uint32_t pool_next;
static qv_spinlock_t pool_lock;

void *alloc_pages(size_t size, size_t align) {
    uint32_t pages = (uint32_t)((size + 4095) / 4096);
    uintptr_t amask = (align > 4096 ? align : 4096) - 1;
    void *p = NULL;

    qv_spin_lock(&pool_lock);
    uint32_t first = pool_next;
    while (first < POOL_PAGES && ((uintptr_t)pool[first] & amask))
        first++;
    if (pages && first + pages <= POOL_PAGES) {
        pool_next = first + pages;
        p = pool[first];
    }
    qv_spin_unlock(&pool_lock);
    return p;
}

void free_pages_impl(void *ptr) { (void)ptr; }
void *page_alloc(void) { return alloc_pages(4096, 4096); }
void page_free(void *page) { (void)page; }
void *kmalloc(size_t size) { return alloc_pages(size, 4096); }
void kfree(void *ptr) { (void)ptr; }
uint64_t virt_to_phys_impl(void *virt) { return (uint64_t)(uintptr_t)virt; }
void *phys_to_virt_impl(uint64_t phys) { return (void *)(uintptr_t)phys; }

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
    puts_("\nEL2 exception (hypervisor bug) on CPU ");
    putdec(el2_cpu_index());
    puts_(": type ");
    puthex(type);
    puts_(" ESR ");
    puthex(esr);
    puts_(" ELR ");
    puthex(elr);
    puts_(" FAR ");
    puthex(far);
    puts_("\n" QV_LINUX_FAIL "\n");
    el2_system_off();
}

/* ===========================================================================
 * CPUs
 * ===========================================================================
 */

extern char __image_start[], __image_end[];

static el2_mmu_t mmu;
static vm_t vm;
static el2_cpu_boot_t boot[MAX_CPUS];
static uint8_t stacks[MAX_CPUS][STACK_SIZE] __attribute__((aligned(16)));
static volatile uint32_t cpu_up[MAX_CPUS], cpu_done[MAX_CPUS], go;

static int mmu_on(void) {
    const el2_mem_region_t map[] = {
        {0, 0x40000000ULL, EL2_MEM_DEVICE},
        {HOST_RAM_BASE, HOST_RAM_SIZE, EL2_MEM_NORMAL},
    };
    if (el2_mmu_build(&mmu, map, 2, (uint8_t)(read_sysreg(id_aa64mmfr0_el1) & 0xF)) < 0)
        return -1;
    dcache_inval_poc(__image_start, (uint64_t)(__image_end - __image_start));
    el2_mmu_enable(&mmu);
    return el2_mmu_is_on() ? 0 : -1;
}

/* After its MMU is on (el2_secondary_entry): set up, wait for the VM. */
static void secondary_main(void *arg) {
    uint32_t cpu = (uint32_t)(uintptr_t)arg;

    if (el2_init() == 0) {
        write_sysreg(cnthctl_el2, read_sysreg(cnthctl_el2) | CNTHCTL_EL2_EVNT);
        gic_hyp_cpu_init();
        cpu_up[cpu] = 1;
    }
    cpu_sev();
    while (!go)
        cpu_wfe();
    if (cpu_up[cpu] && cpu < vm.nr_vcpus)
        vm_pcpu_loop(&vm, cpu);
    cpu_done[cpu] = 1;
    cpu_sev();
    for (;;)
        cpu_wfe();
}

/* Bring up CPUs 1.. until the firmware says there are no more. */
static uint32_t start_secondaries(void) {
    uint32_t n = 1;
    for (uint32_t cpu = 1; cpu < MAX_CPUS; cpu++) {
        uint64_t mpidr = ((uint64_t)(cpu / 16) << 8) | (cpu % 16);
        el2_cpu_boot_init(&boot[cpu], &mmu, (uint64_t)(uintptr_t)(stacks[cpu] + STACK_SIZE),
                          secondary_main, (void *)(uintptr_t)cpu);
        if (el2_cpu_on(mpidr, &boot[cpu], STACK_SIZE) != PSCI_RET_SUCCESS)
            break;
        for (uint32_t spin = 0; !cpu_up[cpu] && spin < 200000000u; spin++)
            cpu_relax();
        if (!cpu_up[cpu]) {
            puts_("  CPU ");
            putdec(cpu);
            puts_(" did not come up\n");
            break;
        }
        n++;
    }
    return n;
}

/* ===========================================================================
 * The guest
 * ===========================================================================
 */

static const char *shutdown_name(int s) {
    switch (s) {
    case VM_SHUTDOWN_OFF:
        return "PSCI SYSTEM_OFF";
    case VM_SHUTDOWN_RESET:
        return "PSCI SYSTEM_RESET";
    case VM_SHUTDOWN_ERROR:
        return "an exit it could not handle";
    case VM_SHUTDOWN_HOST:
        return "the host";
    default:
        return "still running";
    }
}

static void stat(const char *name, uint64_t v) {
    puts_(" ");
    puts_(name);
    puts_(" ");
    putdec(v);
}

static int check(int ok, const char *what) {
    puts_(ok ? "  ok    " : "  FAIL  ");
    puts_(what);
    puts_("\n");
    return ok ? 0 : 1;
}

void qv_linux_main(void) {
    int bad = 0;

    puts_("\nQuantaVirt AArch64: Linux guest at EL1 (QEMU virt, EL2 entry)\n");
    if (el2_init() < 0 || mmu_on() < 0 || gic_init() < 0) {
        puts_("EL2, MMU or GIC setup failed\n" QV_LINUX_FAIL "\n");
        el2_system_off();
    }
    gic_dist_enable();
    gic_hyp_cpu_init();
    write_sysreg(cnthctl_el2, read_sysreg(cnthctl_el2) | CNTHCTL_EL2_EVNT);

    uint32_t ncpus = start_secondaries();
    puts_("  physical CPUs up: ");
    putdec(ncpus);
    puts_(" (one vCPU pinned to each)\n");

    /* The kernel QEMU loaded: an arm64 Image header ("ARM\x64" at 0x38) */
    const uint32_t *hdr = (const uint32_t *)(uintptr_t)KERNEL_IPA;
    dcache_inval_poc(hdr, 64);
    uint64_t image_size = ((const uint64_t *)hdr)[2];
    if (hdr[14] != 0x644D5241u || image_size == 0 ||
        KERNEL_IPA + image_size > DTB_IPA) {
        puts_("  no arm64 Image at ");
        puthex(KERNEL_IPA);
        puts_(" (QEMU -device loader,file=Image,addr=...)\n" QV_LINUX_FAIL "\n");
        el2_system_off();
    }
    puts_("  kernel Image: ");
    putdec(image_size >> 10);
    puts_(" KiB at ");
    puthex(KERNEL_IPA);
    puts_("\n");

    if (vm_init(&vm, 1, ncpus, 64, 40) < 0 ||
        vm_map(&vm, GUEST_RAM, GUEST_RAM, GUEST_RAM_SIZE, VM_S2_RAM) < 0 ||
        vm_map(&vm, UART_BASE, UART_BASE, 0x1000, S2_DEVICE_MEMORY) < 0 ||
        vm_forward_spi(&vm, GIC_SPI_BASE + UART_SPI) < 0) {
        puts_("  VM setup failed\n" QV_LINUX_FAIL "\n");
        el2_system_off();
    }

    const vm_fdt_cfg_t dt = {
        .nr_cpus = ncpus,
        .mem_base = GUEST_RAM,
        .mem_size = GUEST_RAM_SIZE,
        .gicd_base = VM_GICD_IPA,
        .gicr_base = VM_GICR_IPA,
        .uart_base = UART_BASE,
        .uart_spi = UART_SPI,
        .bootargs = BOOTARGS,
    };
    int dtb_size = vm_fdt_virt((void *)(uintptr_t)DTB_IPA, DTB_MAX, &dt);
    if (dtb_size < 0) {
        puts_("  device tree did not fit\n" QV_LINUX_FAIL "\n");
        el2_system_off();
    }
    /* The guest reads it with its MMU off: to memory, not the cache */
    dcache_clean_poc((void *)(uintptr_t)DTB_IPA, (uint64_t)dtb_size);
    puts_("  device tree: ");
    putdec((uint64_t)dtb_size);
    puts_(" bytes at ");
    puthex(DTB_IPA);
    puts_("\n  bootargs: " BOOTARGS "\n\n");

    vm_vcpu_start(&vm, 0, KERNEL_IPA, DTB_IPA);
    go = 1;
    cpu_sev();

    vm_pcpu_loop(&vm, 0);

    /* Everyone out of the guest */
    for (uint32_t c = 1; c < ncpus; c++)
        for (uint32_t spin = 0; !cpu_done[c] && spin < 200000000u; spin++)
            cpu_relax();

    puts_("\nQuantaVirt AArch64: guest stopped by ");
    puts_(shutdown_name(vm.shutdown));
    puts_("\n");
    if (vm.shutdown == VM_SHUTDOWN_ERROR) {
        puts_("  vCPU ");
        putdec(vm.err.vcpu);
        puts_(": ");
        puts_(el2_ec_name((uint32_t)((vm.err.esr >> 26) & 0x3F)));
        puts_(" ESR ");
        puthex(vm.err.esr);
        puts_(" PC ");
        puthex(vm.err.pc);
        puts_(" IPA ");
        puthex(vm.err.ipa);
        puts_("\n");
    }

    uint64_t sgis = 0, fp = 0;
    int all_ran = 1, all_timer = 1;
    for (uint32_t c = 0; c < ncpus; c++) {
        const vm_vcpu_stats_t *s = &vm.vcpu[c].stats;
        puts_("  vCPU ");
        putdec(c);
        puts_(":");
        stat("exits", s->exits);
        stat("irqs", s->irqs);
        stat("vtimer", s->vtimer_irqs);
        stat("uart-irqs", s->fwd_irqs);
        stat("sgis", s->sgis_sent);
        stat("kicks", s->kicks_sent);
        stat("mmio", s->mmio);
        stat("psci", s->psci);
        stat("fp-loads", s->fp_switches);
        stat("id-reads", s->id_reads);
        stat("undef", s->undefs);
        puts_("\n");
        if (s->undefs) {
            puts_("    last UNDEFINED: ESR ");
            puthex(s->last_undef_esr);
            puts_(" PC ");
            puthex(s->last_undef_pc);
            puts_("\n");
        }
        sgis += s->sgis_sent;
        fp += s->fp_switches;
        if (!s->exits)
            all_ran = 0;
        if (!s->vtimer_irqs)
            all_timer = 0;
    }

    bad |= check(vm.shutdown == VM_SHUTDOWN_OFF, "guest powered itself off (PSCI SYSTEM_OFF)");
    bad |= check(ncpus >= 2, "SMP: at least two physical CPUs, one vCPU each");
    bad |= check(all_ran, "every vCPU ran (PSCI CPU_ON from the guest)");
    bad |= check(all_timer, "every vCPU took virtual timer interrupts (PPI 27, forwarded)");
    bad |= check(sgis > 0, "the guest sent IPIs (ICC_SGI1R_EL1, emulated)");
    bad |= check(fp > 0, "guest FP/SIMD use trapped and loaded (lazy switch)");
    /* Not a check: QEMU's PL011 takes the guest's console output as fast
     * as it is written, so the driver may never need its TX interrupt.
     * The forwarding path is covered by tests/unit/test_aarch64_vm.c. */
    uint64_t uart = 0;
    for (uint32_t c = 0; c < ncpus; c++)
        uart += vm.vcpu[c].stats.fwd_irqs;
    puts_("  info  PL011 interrupts (SPI 33, passed through): ");
    putdec(uart);
    puts_("\n");

    puts_(bad ? QV_LINUX_FAIL "\n" : QV_LINUX_PASS "\n");
    el2_system_off();
}
