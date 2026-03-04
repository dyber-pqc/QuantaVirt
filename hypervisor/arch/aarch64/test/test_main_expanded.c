/* ===========================================================================
 * QuantaVirt AArch64 - Expanded Test Suite
 * File: test/test_main.c
 * ===========================================================================
 */

#include <stdint.h>
#include <stdbool.h>

/* UART functions from boot.S */
extern void uart_putc(char c);
extern void uart_puts(const char *s);
extern void uart_puthex(uint64_t val);

/* EL2 functions */
extern int el2_check_support(void);
extern int el2_init(void);
extern int el2_has_vhe(void);
extern int el2_has_gicv3_sysreg(void);
extern uint8_t el2_get_pa_range(void);

/* Stage2 functions */
extern int s2_init(void *ctx, uint16_t vmid, uint8_t ipa_bits);
extern int s2_map_page(void *ctx, uint64_t ipa, uint64_t pa, uint64_t attrs);
extern int s2_translate(void *ctx, uint64_t ipa, uint64_t *pa);
extern uint64_t s2_make_vtcr(uint8_t ipa_bits, uint8_t granule);
extern uint64_t s2_make_vttbr(uint64_t root_pa, uint16_t vmid);

/* vCPU functions */
extern int vcpu_init(void *vcpu, uint16_t vmid);
extern void vcpu_set_entry(void *vcpu, uint64_t entry, uint64_t arg);

/* System register access */
#define read_sysreg(reg) ({ uint64_t __val; __asm__ volatile ("mrs %0, " #reg : "=r"(__val)); __val; })
#define write_sysreg(reg, val) do { uint64_t __v = (val); __asm__ volatile ("msr " #reg ", %0" : : "r"(__v)); } while(0)

#define isb() __asm__ volatile ("isb" ::: "memory")
#define dsb() __asm__ volatile ("dsb sy" ::: "memory")

/* ===========================================================================
 * Test Framework
 * ===========================================================================
 */

static int tests_run = 0;
static int tests_passed = 0;
static int tests_skipped = 0;

static void print_result(const char *name, int pass) {
    uart_puts("  [");
    uart_puts(pass ? "\033[32mPASS\033[0m" : "\033[31mFAIL\033[0m");
    uart_puts("] ");
    uart_puts(name);
    uart_puts("\n");
    tests_run++;
    if (pass) tests_passed++;
}

static void print_skip(const char *name, const char *reason) {
    uart_puts("  [\033[33mSKIP\033[0m] ");
    uart_puts(name);
    uart_puts(" - ");
    uart_puts(reason);
    uart_puts("\n");
    tests_skipped++;
}

static void print_hex(const char *label, uint64_t val) {
    uart_puts("         ");
    uart_puts(label);
    uart_puts(": 0x");
    uart_puthex(val);
    uart_puts("\n");
}

static void print_section(const char *name) {
    uart_puts("\n\033[1m--- ");
    uart_puts(name);
    uart_puts(" ---\033[0m\n");
}

/* ===========================================================================
 * Memory for Tests
 * ===========================================================================
 */

/* Simple memory pool for testing */
static uint8_t memory_pool[256 * 1024] __attribute__((aligned(4096)));
static uint32_t pool_offset = 0;

void *test_alloc(uint32_t size, uint32_t align) {
    pool_offset = (pool_offset + align - 1) & ~(align - 1);
    if (pool_offset + size > sizeof(memory_pool)) {
        return 0;
    }
    void *ptr = &memory_pool[pool_offset];
    pool_offset += size;
    /* Zero it */
    uint8_t *p = ptr;
    for (uint32_t i = 0; i < size; i++) p[i] = 0;
    return ptr;
}

void *kmalloc(uint64_t size) { return test_alloc(size, 16); }
void kfree(void *ptr) { (void)ptr; }
void *page_alloc(void) { return test_alloc(4096, 4096); }
void page_free(void *p) { (void)p; }
void *alloc_pages(uint64_t size, uint64_t align) { return test_alloc(size, align); }
uint64_t virt_to_phys(void *v) { return (uint64_t)v; }
void *phys_to_virt(uint64_t p) { return (void *)p; }

/* ===========================================================================
 * Test: Exception Level
 * ===========================================================================
 */

static void test_exception_level(void) {
    print_section("Exception Level");
    
    uint64_t current_el = read_sysreg(CurrentEL);
    uint64_t el = (current_el >> 2) & 0x3;
    
    print_hex("CurrentEL", current_el);
    uart_puts("         Running at EL");
    uart_putc('0' + el);
    uart_puts("\n");
    
    print_result("Running at EL2", el == 2);
}

/* ===========================================================================
 * Test: CPU Features
 * ===========================================================================
 */

static void test_cpu_features(void) {
    print_section("CPU Features");
    
    uint64_t midr = read_sysreg(midr_el1);
    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    uint64_t mmfr0 = read_sysreg(id_aa64mmfr0_el1);
    
    print_hex("MIDR_EL1", midr);
    print_hex("ID_AA64PFR0_EL1", pfr0);
    print_hex("ID_AA64MMFR0_EL1", mmfr0);
    
    /* Decode implementer */
    uint8_t impl = (midr >> 24) & 0xFF;
    uart_puts("         Implementer: ");
    if (impl == 0x41) uart_puts("ARM");
    else if (impl == 0x51) uart_puts("Qualcomm");
    else if (impl == 0x43) uart_puts("Cavium");
    else { uart_puts("0x"); uart_puthex(impl); }
    uart_puts("\n");
    
    print_result("EL2 supported", ((pfr0 >> 8) & 0xF) >= 1);
    print_result("GICv3 sysreg supported", ((pfr0 >> 24) & 0xF) >= 1);
    
    /* Check VHE support */
    int vhe = ((pfr0 >> 8) & 0xF) >= 2;
    uart_puts("         VHE: ");
    uart_puts(vhe ? "supported" : "not supported");
    uart_puts("\n");
    
    /* PA range */
    uint64_t pa_range = mmfr0 & 0xF;
    static const char *pa_sizes[] = {"32-bit", "36-bit", "40-bit", "42-bit", "44-bit", "48-bit", "52-bit"};
    uart_puts("         PA range: ");
    if (pa_range < 7) uart_puts(pa_sizes[pa_range]);
    else uart_puts("unknown");
    uart_puts("\n");
    
    print_result("PA range >= 40-bit", pa_range >= 2);
}

/* ===========================================================================
 * Test: EL2 Initialization
 * ===========================================================================
 */

static void test_el2_init(void) {
    print_section("EL2 Initialization");
    
    int ret = el2_check_support();
    print_result("el2_check_support()", ret == 0);
    
    if (ret != 0) {
        print_skip("el2_init()", "check_support failed");
        return;
    }
    
    ret = el2_init();
    print_result("el2_init()", ret == 0);
    
    /* Verify HCR_EL2 */
    uint64_t hcr = read_sysreg(hcr_el2);
    print_hex("HCR_EL2", hcr);
    print_result("HCR_EL2.VM set (bit 0)", (hcr & (1UL << 0)) != 0);
    print_result("HCR_EL2.RW set (bit 31)", (hcr & (1UL << 31)) != 0);
    print_result("HCR_EL2.TSC set (bit 19)", (hcr & (1UL << 19)) != 0);
    
    /* Verify VTCR_EL2 */
    uint64_t vtcr = read_sysreg(vtcr_el2);
    print_hex("VTCR_EL2", vtcr);
    print_result("VTCR_EL2 configured", vtcr != 0);
    
    /* Decode VTCR */
    uint8_t t0sz = vtcr & 0x3F;
    uint8_t sl0 = (vtcr >> 6) & 0x3;
    uart_puts("         T0SZ: ");
    uart_putc('0' + t0sz / 10);
    uart_putc('0' + t0sz % 10);
    uart_puts(" (IPA: ");
    uart_putc('0' + (64 - t0sz) / 10);
    uart_putc('0' + (64 - t0sz) % 10);
    uart_puts("-bit)\n");
    uart_puts("         SL0: ");
    uart_putc('0' + sl0);
    uart_puts("\n");
}

/* ===========================================================================
 * Test: vCPU State Management
 * ===========================================================================
 */

/* vCPU state structure (must match el2.h) */
typedef struct {
    uint64_t x[31];
    uint64_t sp_el0;
    uint64_t sp_el1;
    uint64_t pc;
    uint64_t pstate;
    uint8_t padding[256];  /* Simplified - actual struct is larger */
} test_vcpu_gp_t;

typedef struct {
    test_vcpu_gp_t gp;
    uint8_t rest[4096 - sizeof(test_vcpu_gp_t)];  /* Padding to allow for full struct */
} test_vcpu_t;

static test_vcpu_t test_vcpu __attribute__((aligned(4096)));

static void test_vcpu_management(void) {
    print_section("vCPU State Management");
    
    int ret = vcpu_init(&test_vcpu, 1);
    print_result("vcpu_init(vmid=1)", ret == 0);
    
    /* Set entry point */
    vcpu_set_entry(&test_vcpu, 0x80000000, 0xDEADBEEF);
    print_result("vcpu_set_entry()", test_vcpu.gp.pc == 0x80000000);
    print_result("Entry arg set", test_vcpu.gp.x[0] == 0xDEADBEEF);
    
    print_hex("vCPU PC", test_vcpu.gp.pc);
    print_hex("vCPU X0", test_vcpu.gp.x[0]);
}

/* ===========================================================================
 * Test: Stage 2 Translation
 * ===========================================================================
 */

/* Minimal s2_context - must match stage2.h layout */
typedef struct {
    void *root;
    uint64_t root_pa;
    uint16_t vmid;
    uint8_t ipa_bits;
    uint8_t start_level;
    uint64_t vtcr_el2;
    uint64_t vttbr_el2;
    uint64_t tables_allocated;
    uint64_t pages_mapped;
} test_s2_ctx_t;

static test_s2_ctx_t s2_ctx __attribute__((aligned(64)));

static void test_stage2(void) {
    print_section("Stage 2 Translation");
    
    /* Test VTCR/VTTBR generation */
    uint64_t vtcr = s2_make_vtcr(40, 0);  /* 40-bit IPA, 4KB granule */
    print_hex("s2_make_vtcr(40)", vtcr);
    
    uint8_t t0sz = vtcr & 0x3F;
    print_result("VTCR T0SZ correct", t0sz == 24);  /* 64 - 40 = 24 */
    
    uint64_t vttbr = s2_make_vttbr(0x80000000, 1);
    print_hex("s2_make_vttbr()", vttbr);
    print_result("VTTBR has root PA", (vttbr & 0xFFFFFFFFF000UL) == 0x80000000);
    print_result("VTTBR has VMID", ((vttbr >> 48) & 0xFFFF) == 1);
    
    /* Initialize Stage 2 context */
    pool_offset = 0;  /* Reset allocator */
    int ret = s2_init(&s2_ctx, 1, 40);
    print_result("s2_init(vmid=1, ipa=40)", ret == 0);
    
    if (ret == 0) {
        print_hex("S2 root table", (uint64_t)s2_ctx.root);
        print_hex("S2 VTCR_EL2", s2_ctx.vtcr_el2);
        print_hex("S2 VTTBR_EL2", s2_ctx.vttbr_el2);
        
        /* Map a page: IPA 0x8000_0000 -> PA 0x4000_0000 */
        #define S2_NORMAL_MEMORY 0x00000000000007FDUL  /* Simplified attrs */
        ret = s2_map_page(&s2_ctx, 0x80000000, 0x40000000, S2_NORMAL_MEMORY);
        print_result("s2_map_page()", ret == 0);
        
        if (ret == 0) {
            /* Translate back */
            uint64_t pa = 0;
            ret = s2_translate(&s2_ctx, 0x80000000, &pa);
            print_result("s2_translate()", ret == 0);
            print_hex("Translated PA", pa);
            print_result("PA matches", pa == 0x40000000);
            
            uart_puts("         Tables allocated: ");
            uart_puthex(s2_ctx.tables_allocated);
            uart_puts("\n         Pages mapped: ");
            uart_puthex(s2_ctx.pages_mapped);
            uart_puts("\n");
        }
    }
}

/* ===========================================================================
 * Test: System Register Trapping Configuration
 * ===========================================================================
 */

static void test_sysreg_config(void) {
    print_section("System Register Configuration");
    
    uint64_t sctlr = read_sysreg(sctlr_el2);
    uint64_t vbar = read_sysreg(vbar_el2);
    uint64_t cptr = read_sysreg(cptr_el2);
    
    print_hex("SCTLR_EL2", sctlr);
    print_hex("VBAR_EL2", vbar);
    print_hex("CPTR_EL2", cptr);
    
    print_result("VBAR_EL2 set", vbar != 0);
    
    /* Check floating point not trapped */
    int fp_trap = (cptr >> 10) & 0x3;
    print_result("FP/SIMD not trapped", fp_trap == 0);
}

/* ===========================================================================
 * Test: GIC System Registers (if available)
 * ===========================================================================
 */

#define ICC_SRE_EL2     "S3_4_C12_C9_5"
#define ICC_PMR_EL1     "S3_0_C4_C6_0"
#define ICH_HCR_EL2     "S3_4_C12_C11_0"
#define ICH_VTR_EL2     "S3_4_C12_C11_1"

#define read_sysreg_s(reg) ({ uint64_t __v; __asm__ volatile ("mrs %0, " reg : "=r"(__v)); __v; })
#define write_sysreg_s(reg, val) do { uint64_t __v = (val); __asm__ volatile ("msr " reg ", %0" : : "r"(__v)); } while(0)

static void test_gic_sysregs(void) {
    print_section("GIC System Registers");
    
    /* Check if GICv3 sysreg interface is available */
    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    int gic_version = (pfr0 >> 24) & 0xF;
    
    if (gic_version < 1) {
        print_skip("GIC sysreg tests", "GICv3 not available");
        return;
    }
    
    /* Enable system register interface */
    uint64_t sre = read_sysreg_s(ICC_SRE_EL2);
    sre |= 0x1;  /* SRE enable */
    write_sysreg_s(ICC_SRE_EL2, sre);
    isb();
    
    sre = read_sysreg_s(ICC_SRE_EL2);
    print_hex("ICC_SRE_EL2", sre);
    print_result("ICC_SRE_EL2.SRE set", (sre & 1) != 0);
    
    /* Read ICH_VTR_EL2 for vGIC capabilities */
    uint64_t vtr = read_sysreg_s(ICH_VTR_EL2);
    print_hex("ICH_VTR_EL2", vtr);
    
    uint32_t list_regs = (vtr & 0x1F) + 1;
    uint32_t pri_bits = ((vtr >> 29) & 0x7) + 1;
    
    uart_puts("         List registers: ");
    uart_putc('0' + list_regs / 10);
    uart_putc('0' + list_regs % 10);
    uart_puts("\n         Priority bits: ");
    uart_putc('0' + pri_bits);
    uart_puts("\n");
    
    print_result("Has list registers", list_regs >= 4);
    print_result("Has priority bits", pri_bits >= 5);
}

/* ===========================================================================
 * Test: Timer Registers
 * ===========================================================================
 */

static void test_timers(void) {
    print_section("Timer Configuration");
    
    uint64_t cntfrq = read_sysreg(cntfrq_el0);
    uint64_t cntvct = read_sysreg(cntvct_el0);
    uint64_t cnthctl = read_sysreg(cnthctl_el2);
    
    print_hex("CNTFRQ_EL0", cntfrq);
    print_hex("CNTVCT_EL0", cntvct);
    print_hex("CNTHCTL_EL2", cnthctl);
    
    /* Frequency should be reasonable (1MHz - 1GHz) */
    print_result("Timer frequency valid", cntfrq >= 1000000 && cntfrq <= 1000000000);
    
    /* Counter should be running */
    dsb();
    uint64_t cntvct2 = read_sysreg(cntvct_el0);
    print_result("Timer counter running", cntvct2 > cntvct);
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

void test_main(void) {
    uart_puts("\n\033[1;36m");
    uart_puts("============================================\n");
    uart_puts("  QuantaVirt AArch64 Hypervisor Test Suite\n");
    uart_puts("  Running on QEMU virt machine\n");
    uart_puts("============================================\n");
    uart_puts("\033[0m");
    
    test_exception_level();
    test_cpu_features();
    test_el2_init();
    test_vcpu_management();
    test_stage2();
    test_sysreg_config();
    test_gic_sysregs();
    test_timers();
    
    uart_puts("\n\033[1m============================================\n");
    uart_puts("  Results: ");
    
    /* Print passed count */
    if (tests_passed >= 10) uart_putc('0' + tests_passed / 10);
    uart_putc('0' + tests_passed % 10);
    uart_puts(" / ");
    if (tests_run >= 10) uart_putc('0' + tests_run / 10);
    uart_putc('0' + tests_run % 10);
    uart_puts(" passed");
    
    if (tests_skipped > 0) {
        uart_puts(", ");
        uart_putc('0' + tests_skipped);
        uart_puts(" skipped");
    }
    
    uart_puts("\n============================================\033[0m\n");
    
    if (tests_passed == tests_run) {
        uart_puts("\n\033[32m*** ALL TESTS PASSED ***\033[0m\n\n");
    } else {
        uart_puts("\n\033[31m*** SOME TESTS FAILED ***\033[0m\n\n");
    }
    
    uart_puts("Test complete. Halting. (Ctrl+A, X to exit QEMU)\n");
}

/* Platform-specific implementations needed by stage2.c */
uint64_t virt_to_phys_impl(void *v) { return (uint64_t)v; }
void *phys_to_virt_impl(uint64_t p) { return (void *)p; }
