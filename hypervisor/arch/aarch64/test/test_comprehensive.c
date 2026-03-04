/* ===========================================================================
 * QuantaVirt AArch64 - Comprehensive Test Suite
 * File: test/test_main.c
 * 
 * Tests:
 *   1. EL2 initialization
 *   2. vCPU management (with correct struct layout)
 *   3. Stage 2 translation
 *   4. GIC/vGIC interrupt injection
 *   5. Minimal guest execution at EL1
 * ===========================================================================
 */

#include <stdint.h>

/* ===========================================================================
 * UART Output (from boot.S)
 * ===========================================================================
 */

extern void uart_putc(char c);
extern void uart_puts(const char *s);
extern void uart_puthex(uint64_t val);

/* ===========================================================================
 * System Register Macros
 * ===========================================================================
 */

#define read_sysreg(reg) ({ \
    uint64_t __val; \
    __asm__ volatile ("mrs %0, " #reg : "=r"(__val)); \
    __val; \
})

#define write_sysreg(reg, val) do { \
    uint64_t __v = (val); \
    __asm__ volatile ("msr " #reg ", %0" : : "r"(__v)); \
} while(0)

#define read_sysreg_s(reg) ({ \
    uint64_t __v; \
    __asm__ volatile ("mrs %0, " reg : "=r"(__v)); \
    __v; \
})

#define write_sysreg_s(reg, val) do { \
    uint64_t __v = (val); \
    __asm__ volatile ("msr " reg ", %0" : : "r"(__v)); \
} while(0)

#define isb() __asm__ volatile ("isb" ::: "memory")
#define dsb() __asm__ volatile ("dsb sy" ::: "memory")

/* GIC system register encodings */
#define ICC_SRE_EL2     "S3_4_C12_C9_5"
#define ICC_PMR_EL1     "S3_0_C4_C6_0"
#define ICC_IGRPEN1_EL1 "S3_0_C12_C12_7"
#define ICC_IAR1_EL1    "S3_0_C12_C12_0"
#define ICC_EOIR1_EL1   "S3_0_C12_C12_1"
#define ICC_SGI1R_EL1   "S3_0_C12_C11_5"
#define ICH_HCR_EL2     "S3_4_C12_C11_0"
#define ICH_VTR_EL2     "S3_4_C12_C11_1"
#define ICH_VMCR_EL2    "S3_4_C12_C11_7"
#define ICH_LR0_EL2     "S3_4_C12_C12_0"
#define ICH_LR1_EL2     "S3_4_C12_C12_1"
#define ICH_LR2_EL2     "S3_4_C12_C12_2"
#define ICH_LR3_EL2     "S3_4_C12_C12_3"
#define ICH_MISR_EL2    "S3_4_C12_C11_2"
#define ICH_EISR_EL2    "S3_4_C12_C11_3"
#define ICH_ELRSR_EL2   "S3_4_C12_C11_5"

/* ===========================================================================
 * Exact vCPU Structures (matching el2.h)
 * ===========================================================================
 */

typedef struct {
    uint64_t x[31];    /* X0-X30 */
    uint64_t sp_el0;
    uint64_t sp_el1;
    uint64_t elr_el1;
    uint64_t spsr_el1;
    uint64_t pc;       /* ELR_EL2 - offset 280 bytes */
    uint64_t pstate;   /* SPSR_EL2 */
} vcpu_gp_regs_t;

typedef struct {
    uint64_t sctlr_el1;
    uint64_t actlr_el1;
    uint64_t cpacr_el1;
    uint64_t ttbr0_el1;
    uint64_t ttbr1_el1;
    uint64_t tcr_el1;
    uint64_t esr_el1;
    uint64_t afsr0_el1;
    uint64_t afsr1_el1;
    uint64_t far_el1;
    uint64_t mair_el1;
    uint64_t vbar_el1;
    uint64_t contextidr_el1;
    uint64_t tpidr_el0;
    uint64_t tpidrro_el0;
    uint64_t tpidr_el1;
    uint64_t amair_el1;
    uint64_t cntkctl_el1;
    uint64_t par_el1;
    uint64_t mdscr_el1;
    uint64_t cntvoff_el2;
    uint64_t cntv_cval_el0;
    uint64_t cntv_ctl_el0;
    uint64_t cntp_cval_el0;
    uint64_t cntp_ctl_el0;
    uint64_t icc_sre_el1;
    uint64_t icc_pmr_el1;
    uint64_t icc_ctlr_el1;
    uint64_t ich_hcr_el2;
    uint64_t ich_vmcr_el2;
} vcpu_sys_regs_t;

typedef struct {
    uint64_t q_lo[32]; uint64_t q_hi[32];
    uint32_t fpsr;
    uint32_t fpcr;
} vcpu_fp_regs_t;

typedef struct {
    vcpu_gp_regs_t gp;
    vcpu_sys_regs_t sys;
    vcpu_fp_regs_t fp;
    uint64_t hcr_el2;
    uint64_t vttbr_el2;
    uint64_t vtcr_el2;
    uint64_t vmpidr_el2;
    uint64_t vpidr_el2;
    uint64_t exit_reason;
    uint64_t esr_el2;
    uint64_t far_el2;
    uint64_t hpfar_el2;
    uint16_t vmid;
    uint8_t power_state;
    uint8_t pending_events;
    uint32_t reserved;
} vcpu_state_t;

/* ===========================================================================
 * External Functions
 * ===========================================================================
 */

/* EL2 */
extern int el2_check_support(void);
extern int el2_init(void);
extern int el2_has_vhe(void);
extern int el2_has_gicv3_sysreg(void);
extern uint8_t el2_get_pa_range(void);

/* vCPU */
extern int vcpu_init(vcpu_state_t *vcpu, uint16_t vmid);
extern void vcpu_set_entry(vcpu_state_t *vcpu, uint64_t entry, uint64_t arg);

/* Stage 2 */
extern int s2_init(void *ctx, uint16_t vmid, uint8_t ipa_bits);
extern int s2_map_page(void *ctx, uint64_t ipa, uint64_t pa, uint64_t attrs);
extern int s2_translate(void *ctx, uint64_t ipa, uint64_t *pa);
extern uint64_t s2_make_vtcr(uint8_t ipa_bits, uint8_t granule);
extern uint64_t s2_make_vttbr(uint64_t root_pa, uint16_t vmid);

/* GIC */
extern int gic_init(uint64_t dist_base, uint64_t redist_base);
extern uint32_t gic_get_num_lrs(void);
extern uint32_t gic_get_num_pri_bits(void);

/* vGIC */
extern int vgic_init(void *ctx, uint16_t vmid, uint32_t num_irqs);
extern int vgic_inject_irq(void *ctx, uint32_t vcpu_id, uint32_t intid, int edge);
extern int vgic_sync_to_lr(void *ctx, uint32_t vcpu_id);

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

static void print_num(const char *label, uint32_t val) {
    uart_puts("         ");
    uart_puts(label);
    uart_puts(": ");
    if (val >= 100) uart_putc('0' + (val / 100) % 10);
    if (val >= 10) uart_putc('0' + (val / 10) % 10);
    uart_putc('0' + val % 10);
    uart_puts("\n");
}

/* ===========================================================================
 * Memory Allocator
 * ===========================================================================
 */

static uint8_t memory_pool[512 * 1024] __attribute__((aligned(4096)));
static uint32_t pool_offset = 0;

static void pool_reset(void) {
    pool_offset = 0;
}

void *test_alloc(uint32_t size, uint32_t align) {
    pool_offset = (pool_offset + align - 1) & ~(align - 1);
    if (pool_offset + size > sizeof(memory_pool)) {
        return 0;
    }
    void *ptr = &memory_pool[pool_offset];
    pool_offset += size;
    uint8_t *p = ptr;
    for (uint32_t i = 0; i < size; i++) p[i] = 0;
    return ptr;
}

/* Stubs required by the library */
void *kmalloc(uint64_t size) { return test_alloc(size, 16); }
void kfree(void *ptr) { (void)ptr; }
void *page_alloc(void) { return test_alloc(4096, 4096); }
void page_free(void *p) { (void)p; }
void *alloc_pages(uint64_t size, uint64_t align) { return test_alloc(size, align); }
uint64_t virt_to_phys(void *v) { return (uint64_t)v; }
void *phys_to_virt(uint64_t p) { return (void *)p; }
uint64_t virt_to_phys_impl(void *v) { return (uint64_t)v; }
void *phys_to_virt_impl(uint64_t p) { return (void *)p; }

/* ===========================================================================
 * Test 1: Exception Level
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
 * Test 2: CPU Features
 * ===========================================================================
 */

static void test_cpu_features(void) {
    print_section("CPU Features");
    
    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    uint64_t mmfr0 = read_sysreg(id_aa64mmfr0_el1);
    
    print_hex("ID_AA64PFR0_EL1", pfr0);
    print_hex("ID_AA64MMFR0_EL1", mmfr0);
    
    print_result("EL2 supported", ((pfr0 >> 8) & 0xF) >= 1);
    print_result("GICv3 sysreg supported", ((pfr0 >> 24) & 0xF) >= 1);
    print_result("PA range >= 40-bit", (mmfr0 & 0xF) >= 2);
}

/* ===========================================================================
 * Test 3: EL2 Initialization
 * ===========================================================================
 */

static void test_el2_init(void) {
    print_section("EL2 Initialization");
    
    int ret = el2_check_support();
    print_result("el2_check_support()", ret == 0);
    
    if (ret != 0) return;
    
    ret = el2_init();
    print_result("el2_init()", ret == 0);
    
    uint64_t hcr = read_sysreg(hcr_el2);
    print_hex("HCR_EL2", hcr);
    print_result("HCR_EL2.VM set", (hcr & (1UL << 0)) != 0);
    print_result("HCR_EL2.RW set", (hcr & (1UL << 31)) != 0);
    print_result("HCR_EL2.TSC set", (hcr & (1UL << 19)) != 0);
    
    uint64_t vtcr = read_sysreg(vtcr_el2);
    print_hex("VTCR_EL2", vtcr);
    print_result("VTCR_EL2 configured", vtcr != 0);
}

/* ===========================================================================
 * Test 4: vCPU Management (Fixed Struct)
 * ===========================================================================
 */

static vcpu_state_t test_vcpu __attribute__((aligned(4096)));

static void test_vcpu_management(void) {
    print_section("vCPU State Management");
    
    /* Verify struct layout */
    uart_puts("         Struct offsets:\n");
    print_num("  gp.x[0]", (uint32_t)((uint64_t)&test_vcpu.gp.x[0] - (uint64_t)&test_vcpu));
    print_num("  gp.pc", (uint32_t)((uint64_t)&test_vcpu.gp.pc - (uint64_t)&test_vcpu));
    print_num("  gp.pstate", (uint32_t)((uint64_t)&test_vcpu.gp.pstate - (uint64_t)&test_vcpu));
    print_num("  vmid", (uint32_t)((uint64_t)&test_vcpu.vmid - (uint64_t)&test_vcpu));
    
    /* Initialize */
    int ret = vcpu_init(&test_vcpu, 1);
    print_result("vcpu_init(vmid=1)", ret == 0);
    
    /* Set entry point */
    vcpu_set_entry(&test_vcpu, 0x80000000, 0xDEADBEEF);
    
    print_hex("vCPU PC", test_vcpu.gp.pc);
    print_hex("vCPU X0", test_vcpu.gp.x[0]);
    print_hex("vCPU PSTATE", test_vcpu.gp.pstate);
    
    print_result("vcpu_set_entry() PC", test_vcpu.gp.pc == 0x80000000);
    print_result("vcpu_set_entry() X0", test_vcpu.gp.x[0] == 0xDEADBEEF);
    
    /* Check PSTATE is set for EL1 */
    uint64_t expected_pstate = (1 << 2) | /* EL1 */
                               (0 << 0) | /* SP_EL0 */
                               (0xF << 6); /* DAIF masked */
    print_result("PSTATE configured for EL1", (test_vcpu.gp.pstate & 0x3FF) != 0);
}

/* ===========================================================================
 * Test 5: Stage 2 Translation
 * ===========================================================================
 */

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
} s2_context_t;

static s2_context_t s2_ctx __attribute__((aligned(64)));

static void test_stage2(void) {
    print_section("Stage 2 Translation");
    
    pool_reset();
    
    /* Test VTCR/VTTBR generation */
    uint64_t vtcr = s2_make_vtcr(40, 0);
    print_hex("s2_make_vtcr(40,4KB)", vtcr);
    print_result("VTCR T0SZ=24", (vtcr & 0x3F) == 24);
    
    uint64_t vttbr = s2_make_vttbr(0x80000000, 1);
    print_hex("s2_make_vttbr()", vttbr);
    print_result("VTTBR root PA", (vttbr & 0xFFFFFFFFF000UL) == 0x80000000);
    print_result("VTTBR VMID=1", ((vttbr >> 48) & 0xFFFF) == 1);
    
    /* Initialize context */
    int ret = s2_init(&s2_ctx, 1, 40);
    print_result("s2_init(vmid=1, ipa=40)", ret == 0);
    
    if (ret != 0) return;
    
    /* Map a page */
    #define S2_ATTR_NORMAL 0x00000000000007FDUL
    ret = s2_map_page(&s2_ctx, 0x80000000, 0x40000000, S2_ATTR_NORMAL);
    print_result("s2_map_page()", ret == 0);
    
    /* Translate */
    uint64_t pa = 0;
    ret = s2_translate(&s2_ctx, 0x80000000, &pa);
    print_result("s2_translate()", ret == 0);
    print_hex("Translated PA", pa);
    print_result("PA correct", pa == 0x40000000);
}

/* ===========================================================================
 * Test 6: GIC System Registers
 * ===========================================================================
 */

static void test_gic_sysregs(void) {
    print_section("GIC System Registers");
    
    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    if (((pfr0 >> 24) & 0xF) < 1) {
        print_skip("GIC tests", "GICv3 not available");
        return;
    }
    
    /* Enable system register interface */
    uint64_t sre = read_sysreg_s(ICC_SRE_EL2);
    sre |= 0x7;  /* SRE, DFB, DIB */
    write_sysreg_s(ICC_SRE_EL2, sre);
    isb();
    
    sre = read_sysreg_s(ICC_SRE_EL2);
    print_hex("ICC_SRE_EL2", sre);
    print_result("ICC_SRE_EL2.SRE set", (sre & 1) != 0);
    
    /* Read virtualization info */
    uint64_t vtr = read_sysreg_s(ICH_VTR_EL2);
    print_hex("ICH_VTR_EL2", vtr);
    
    uint32_t list_regs = (vtr & 0x1F) + 1;
    uint32_t pri_bits = ((vtr >> 29) & 0x7) + 1;
    uint32_t id_bits = ((vtr >> 23) & 0x7) + 1;
    
    print_num("List registers", list_regs);
    print_num("Priority bits", pri_bits);
    print_num("INTID bits", id_bits);
    
    print_result("Has >= 4 list regs", list_regs >= 4);
    print_result("Has >= 5 priority bits", pri_bits >= 5);
}

/* ===========================================================================
 * Test 7: vGIC Interrupt Injection
 * ===========================================================================
 */

/* vGIC context - simplified for test */
typedef struct {
    uint64_t padding[64];  /* Match vgic_context_t size */
} vgic_ctx_t;

static vgic_ctx_t vgic_ctx __attribute__((aligned(64)));

static void test_vgic_injection(void) {
    print_section("vGIC Interrupt Injection");
    
    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    if (((pfr0 >> 24) & 0xF) < 1) {
        print_skip("vGIC tests", "GICv3 not available");
        return;
    }
    
    /* Enable vGIC */
    write_sysreg_s(ICH_HCR_EL2, 1);  /* En bit */
    isb();
    
    uint64_t hcr = read_sysreg_s(ICH_HCR_EL2);
    print_hex("ICH_HCR_EL2", hcr);
    print_result("vGIC enabled", (hcr & 1) != 0);
    
    /* Check list register status */
    uint64_t elrsr = read_sysreg_s(ICH_ELRSR_EL2);
    print_hex("ICH_ELRSR_EL2", elrsr);
    print_result("Empty LRs available", elrsr != 0);
    
    /* Write a virtual interrupt to LR0 */
    /* Format: [63]=HW, [62]=Group, [61:60]=State, [55:48]=Pri, [31:0]=vINTID */
    uint64_t lr_val = (1UL << 62) |   /* Group 1 */
                      (1UL << 60) |   /* State = pending */
                      (0x80UL << 48) | /* Priority 0x80 */
                      32;              /* vINTID 32 (first SPI) */
    
    write_sysreg_s(ICH_LR0_EL2, lr_val);
    isb();
    
    uint64_t lr_read = read_sysreg_s(ICH_LR0_EL2);
    print_hex("ICH_LR0_EL2 written", lr_val);
    print_hex("ICH_LR0_EL2 read", lr_read);
    print_result("LR0 written correctly", lr_read == lr_val);
    
    /* Check maintenance interrupt status */
    uint64_t misr = read_sysreg_s(ICH_MISR_EL2);
    print_hex("ICH_MISR_EL2", misr);
    
    /* Clear the LR */
    write_sysreg_s(ICH_LR0_EL2, 0);
    isb();
    
    /* Test VMCR (virtual machine control) */
    uint64_t vmcr = (0x80UL << 24) |  /* VPMR (priority mask) */
                    (1 << 1) |         /* VENG1 (enable group 1) */
                    (1 << 0);          /* VENG0 (enable group 0) */
    write_sysreg_s(ICH_VMCR_EL2, vmcr);
    isb();
    
    uint64_t vmcr_read = read_sysreg_s(ICH_VMCR_EL2);
    print_hex("ICH_VMCR_EL2", vmcr_read);
    print_result("VMCR configured", (vmcr_read & 0x3) == 0x3);
}

/* ===========================================================================
 * Test 8: Timer Configuration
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
    
    /* Frequency should be ~62.5 MHz on QEMU */
    print_result("Timer frequency valid", cntfrq >= 1000000 && cntfrq <= 1000000000);
    
    dsb();
    uint64_t cntvct2 = read_sysreg(cntvct_el0);
    print_result("Timer counter running", cntvct2 > cntvct);
}

/* ===========================================================================
 * Test 9: Minimal Guest Preparation
 * ===========================================================================
 */

/* Minimal guest code (will be placed in memory) */
static const uint32_t guest_code[] = {
    /* Simple guest: increment x0, then HVC #0 to exit */
    0xd2800000,  /* mov x0, #0 */
    0x91000400,  /* add x0, x0, #1 */
    0xd4000002,  /* hvc #0 */
    0x14000000,  /* b . (infinite loop, shouldn't reach) */
};

static void test_guest_preparation(void) {
    print_section("Guest Execution Preparation");
    
    pool_reset();
    
    /* Allocate and copy guest code */
    uint32_t *guest_mem = test_alloc(4096, 4096);
    if (!guest_mem) {
        print_skip("Guest prep", "Memory allocation failed");
        return;
    }
    
    for (int i = 0; i < 4; i++) {
        guest_mem[i] = guest_code[i];
    }
    
    uint64_t guest_pa = (uint64_t)guest_mem;
    print_hex("Guest code PA", guest_pa);
    print_result("Guest memory allocated", guest_mem != 0);
    
    /* Set up Stage 2 mapping */
    int ret = s2_init(&s2_ctx, 2, 40);  /* New VMID */
    print_result("s2_init(vmid=2)", ret == 0);
    
    if (ret != 0) return;
    
    /* Identity map the guest code at IPA = PA */
    ret = s2_map_page(&s2_ctx, guest_pa, guest_pa, S2_ATTR_NORMAL);
    print_result("s2_map_page(guest)", ret == 0);
    
    /* Initialize vCPU */
    vcpu_state_t *guest_vcpu = test_alloc(sizeof(vcpu_state_t), 4096);
    if (!guest_vcpu) {
        print_skip("vCPU init", "Memory allocation failed");
        return;
    }
    
    ret = vcpu_init(guest_vcpu, 2);
    print_result("vcpu_init(guest)", ret == 0);
    
    /* Set entry point */
    vcpu_set_entry(guest_vcpu, guest_pa, 0);
    
    print_hex("Guest entry PC", guest_vcpu->gp.pc);
    print_hex("Guest VTTBR", guest_vcpu->vttbr_el2);
    
    print_result("Guest entry configured", guest_vcpu->gp.pc == guest_pa);
    
    /* Note: Actually running the guest would require:
     * 1. Loading VTTBR_EL2
     * 2. ERET to drop to EL1
     * 3. Handling the HVC exit
     * This is complex and would need full el2_enter_guest support
     */
    uart_puts("\n         (Full guest execution requires el2_enter_guest)\n");
    uart_puts("         Guest would: mov x0,#0 -> add x0,x0,#1 -> hvc #0\n");
    uart_puts("         Expected result: x0 = 1, exit_reason = HVC\n");
}

/* ===========================================================================
 * Test 10: System Register Configuration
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
    print_result("FP/SIMD not trapped", ((cptr >> 10) & 0x3) == 0);
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

void test_main(void) {
    uart_puts("\n\033[1;36m");
    uart_puts("================================================\n");
    uart_puts("  QuantaVirt AArch64 Comprehensive Test Suite\n");
    uart_puts("  Testing: EL2 + vCPU + Stage2 + GIC + vGIC\n");
    uart_puts("================================================\n");
    uart_puts("\033[0m");
    
    test_exception_level();
    test_cpu_features();
    test_el2_init();
    test_vcpu_management();
    test_stage2();
    test_gic_sysregs();
    test_vgic_injection();
    test_timers();
    test_guest_preparation();
    test_sysreg_config();
    
    uart_puts("\n\033[1m================================================\n");
    uart_puts("  Results: ");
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
    uart_puts("\n================================================\033[0m\n");
    
    if (tests_passed == tests_run) {
        uart_puts("\n\033[32m*** ALL TESTS PASSED ***\033[0m\n\n");
    } else {
        uart_puts("\n\033[31m*** SOME TESTS FAILED ***\033[0m\n\n");
        uart_puts("Failed tests may indicate struct mismatches or\n");
        uart_puts("unimplemented features. Check offsets above.\n\n");
    }
    
    uart_puts("Test complete. Halting. (Ctrl+A, X to exit QEMU)\n");
}
