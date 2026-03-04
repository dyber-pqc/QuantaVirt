#include <stdint.h>

extern void uart_putc(char c);
extern void uart_puts(const char *s);
extern void uart_puthex(uint64_t val);
extern int el2_check_support(void);
extern int el2_init(void);

#define read_sysreg(reg) ({ uint64_t __val; __asm__ volatile ("mrs %0, " #reg : "=r"(__val)); __val; })
#define read_sysreg_s(reg) ({ uint64_t __v; __asm__ volatile ("mrs %0, " reg : "=r"(__v)); __v; })
#define write_sysreg_s(reg, val) do { uint64_t __v = (val); __asm__ volatile ("msr " reg ", %0" : : "r"(__v)); } while(0)
#define isb() __asm__ volatile ("isb" ::: "memory")
#define dsb() __asm__ volatile ("dsb sy" ::: "memory")

#define ICC_SRE_EL2     "S3_4_C12_C9_5"
#define ICH_HCR_EL2     "S3_4_C12_C11_0"
#define ICH_VTR_EL2     "S3_4_C12_C11_1"
#define ICH_VMCR_EL2    "S3_4_C12_C11_7"
#define ICH_LR0_EL2     "S3_4_C12_C12_0"
#define ICH_ELRSR_EL2   "S3_4_C12_C11_5"
#define ICH_MISR_EL2    "S3_4_C12_C11_2"

/* Correct vCPU struct matching el2.h exactly */
typedef struct {
    uint64_t x[31];    /* 0: X0-X30 */
    uint64_t sp_el0;   /* 248 */
    uint64_t sp_el1;   /* 256 */
    uint64_t elr_el1;  /* 264 */
    uint64_t spsr_el1; /* 272 */
    uint64_t pc;       /* 280: ELR_EL2 */
    uint64_t pstate;   /* 288: SPSR_EL2 */
} vcpu_gp_regs_t;

typedef struct {
    vcpu_gp_regs_t gp;
    uint8_t rest[4096 - sizeof(vcpu_gp_regs_t)];
} vcpu_state_t;

extern int vcpu_init(vcpu_state_t *vcpu, uint16_t vmid);
extern void vcpu_set_entry(vcpu_state_t *vcpu, uint64_t entry, uint64_t arg);

extern int s2_init(void *ctx, uint16_t vmid, uint8_t ipa_bits);
extern int s2_map_page(void *ctx, uint64_t ipa, uint64_t pa, uint64_t attrs);
extern int s2_translate(void *ctx, uint64_t ipa, uint64_t *pa);
extern uint64_t s2_make_vtcr(uint8_t ipa_bits, uint8_t granule);
extern uint64_t s2_make_vttbr(uint64_t root_pa, uint16_t vmid);

static int tests_run = 0, tests_passed = 0;

static void print_result(const char *name, int pass) {
    uart_puts("  ["); uart_puts(pass ? "\033[32mPASS\033[0m" : "\033[31mFAIL\033[0m"); uart_puts("] "); uart_puts(name); uart_puts("\n");
    tests_run++; if (pass) tests_passed++;
}

static void print_hex(const char *label, uint64_t val) {
    uart_puts("         "); uart_puts(label); uart_puts(": 0x"); uart_puthex(val); uart_puts("\n");
}

static void print_section(const char *name) {
    uart_puts("\n\033[1m--- "); uart_puts(name); uart_puts(" ---\033[0m\n");
}

/* Memory pool */
static uint8_t memory_pool[256 * 1024] __attribute__((aligned(4096)));
static uint32_t pool_offset = 0;

void *test_alloc(uint32_t size, uint32_t align) {
    pool_offset = (pool_offset + align - 1) & ~(align - 1);
    if (pool_offset + size > sizeof(memory_pool)) return 0;
    void *ptr = &memory_pool[pool_offset];
    pool_offset += size;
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
uint64_t virt_to_phys_impl(void *v) { return (uint64_t)v; }
void *phys_to_virt_impl(uint64_t p) { return (void *)p; }

static vcpu_state_t test_vcpu __attribute__((aligned(4096)));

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
} s2_ctx_t;
static s2_ctx_t s2_ctx __attribute__((aligned(64)));

void test_main(void) {
    uart_puts("\n\033[1;36m");
    uart_puts("================================================\n");
    uart_puts("  QuantaVirt AArch64 - Full Test Suite\n");
    uart_puts("================================================\n");
    uart_puts("\033[0m");

    /* Test 1: Exception Level */
    print_section("Exception Level");
    uint64_t current_el = read_sysreg(CurrentEL);
    uint64_t el = (current_el >> 2) & 0x3;
    print_hex("CurrentEL", current_el);
    uart_puts("         Running at EL"); uart_putc('0' + el); uart_puts("\n");
    print_result("Running at EL2", el == 2);

    /* Test 2: CPU Features */
    print_section("CPU Features");
    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    uint64_t mmfr0 = read_sysreg(id_aa64mmfr0_el1);
    print_hex("ID_AA64PFR0_EL1", pfr0);
    print_result("EL2 supported", ((pfr0 >> 8) & 0xF) >= 1);
    print_result("GICv3 sysreg", ((pfr0 >> 24) & 0xF) >= 1);
    print_result("PA range >= 40-bit", (mmfr0 & 0xF) >= 2);

    /* Test 3: EL2 Init */
    print_section("EL2 Initialization");
    int ret = el2_check_support();
    print_result("el2_check_support()", ret == 0);
    ret = el2_init();
    print_result("el2_init()", ret == 0);
    uint64_t hcr = read_sysreg(hcr_el2);
    print_hex("HCR_EL2", hcr);
    print_result("HCR_EL2.VM set", (hcr & 1) != 0);
    print_result("HCR_EL2.RW set", (hcr & (1UL << 31)) != 0);
    print_result("HCR_EL2.TSC set", (hcr & (1UL << 19)) != 0);
    uint64_t vtcr = read_sysreg(vtcr_el2);
    print_hex("VTCR_EL2", vtcr);
    print_result("VTCR_EL2 configured", vtcr != 0);

    /* Test 4: vCPU Management - FIXED STRUCT */
    print_section("vCPU State Management");
    uart_puts("         gp.pc offset: ");
    uint32_t pc_off = (uint32_t)((uint64_t)&test_vcpu.gp.pc - (uint64_t)&test_vcpu);
    uart_puthex(pc_off); uart_puts(" (expect 280=0x118)\n");
    
    ret = vcpu_init(&test_vcpu, 1);
    print_result("vcpu_init(vmid=1)", ret == 0);
    vcpu_set_entry(&test_vcpu, 0x80000000, 0xDEADBEEF);
    print_hex("vCPU PC", test_vcpu.gp.pc);
    print_hex("vCPU X0", test_vcpu.gp.x[0]);
    print_result("vcpu_set_entry() PC", test_vcpu.gp.pc == 0x80000000);
    print_result("vcpu_set_entry() X0", test_vcpu.gp.x[0] == 0xDEADBEEF);

    /* Test 5: Stage 2 */
    print_section("Stage 2 Translation");
    pool_offset = 0;
    uint64_t test_vtcr = s2_make_vtcr(40, 0);
    print_result("VTCR T0SZ=24", (test_vtcr & 0x3F) == 24);
    uint64_t test_vttbr = s2_make_vttbr(0x80000000, 1);
    print_result("VTTBR root PA", (test_vttbr & 0xFFFFFFFFF000UL) == 0x80000000);
    print_result("VTTBR VMID=1", ((test_vttbr >> 48) & 0xFFFF) == 1);
    ret = s2_init(&s2_ctx, 1, 40);
    print_result("s2_init()", ret == 0);
    ret = s2_map_page(&s2_ctx, 0x80000000, 0x40000000, 0x7FDUL);
    print_result("s2_map_page()", ret == 0);
    uint64_t pa = 0;
    ret = s2_translate(&s2_ctx, 0x80000000, &pa);
    print_result("s2_translate()", ret == 0);
    print_result("PA correct", pa == 0x40000000);

    /* Test 6: GIC System Registers */
    print_section("GIC System Registers");
    uint64_t sre = read_sysreg_s(ICC_SRE_EL2);
    sre |= 0x7;
    write_sysreg_s(ICC_SRE_EL2, sre);
    isb();
    sre = read_sysreg_s(ICC_SRE_EL2);
    print_hex("ICC_SRE_EL2", sre);
    print_result("ICC_SRE_EL2.SRE set", (sre & 1) != 0);
    uint64_t vtr = read_sysreg_s(ICH_VTR_EL2);
    print_hex("ICH_VTR_EL2", vtr);
    uint32_t list_regs = (vtr & 0x1F) + 1;
    uint32_t pri_bits = ((vtr >> 29) & 0x7) + 1;
    uart_puts("         List regs: "); uart_putc('0' + list_regs); uart_puts(", Pri bits: "); uart_putc('0' + pri_bits); uart_puts("\n");
    print_result("Has >= 4 list regs", list_regs >= 4);
    print_result("Has >= 5 pri bits", pri_bits >= 5);

    /* Test 7: vGIC Interrupt Injection */
    print_section("vGIC Interrupt Injection");
    write_sysreg_s(ICH_HCR_EL2, 1);
    isb();
    uint64_t ich_hcr = read_sysreg_s(ICH_HCR_EL2);
    print_hex("ICH_HCR_EL2", ich_hcr);
    print_result("vGIC enabled", (ich_hcr & 1) != 0);
    
    uint64_t elrsr = read_sysreg_s(ICH_ELRSR_EL2);
    print_hex("ICH_ELRSR_EL2 (empty LRs)", elrsr);
    print_result("Empty LRs available", elrsr != 0);
    
    /* Inject virtual IRQ 32 (first SPI) into LR0 */
    uint64_t lr_val = (1UL << 62) |   /* Group 1 */
                      (1UL << 60) |   /* State = pending */
                      (0x80UL << 48) | /* Priority 0x80 */
                      32;              /* vINTID 32 */
    write_sysreg_s(ICH_LR0_EL2, lr_val);
    isb();
    uint64_t lr_read = read_sysreg_s(ICH_LR0_EL2);
    print_hex("LR0 written", lr_val);
    print_hex("LR0 read", lr_read);
    print_result("LR0 write/read", lr_read == lr_val);
    
    /* Configure VMCR */
    uint64_t vmcr = (0x80UL << 24) | (1 << 1) | (1 << 0);
    write_sysreg_s(ICH_VMCR_EL2, vmcr);
    isb();
    uint64_t vmcr_read = read_sysreg_s(ICH_VMCR_EL2);
    print_hex("ICH_VMCR_EL2", vmcr_read);
    print_result("VMCR groups enabled", (vmcr_read & 0x3) == 0x3);
    
    /* Clear LR0 */
    write_sysreg_s(ICH_LR0_EL2, 0);
    isb();

    /* Test 8: Timers */
    print_section("Timer Configuration");
    uint64_t cntfrq = read_sysreg(cntfrq_el0);
    uint64_t cntvct = read_sysreg(cntvct_el0);
    print_hex("CNTFRQ_EL0", cntfrq);
    print_result("Timer freq valid", cntfrq >= 1000000 && cntfrq <= 1000000000);
    dsb();
    uint64_t cntvct2 = read_sysreg(cntvct_el0);
    print_result("Timer running", cntvct2 > cntvct);

    /* Results */
    uart_puts("\n\033[1m================================================\n");
    uart_puts("  Results: ");
    if (tests_passed >= 10) uart_putc('0' + tests_passed / 10);
    uart_putc('0' + tests_passed % 10);
    uart_puts(" / ");
    if (tests_run >= 10) uart_putc('0' + tests_run / 10);
    uart_putc('0' + tests_run % 10);
    uart_puts(" passed\n");
    uart_puts("================================================\033[0m\n");
    
    if (tests_passed == tests_run) {
        uart_puts("\n\033[32m*** ALL TESTS PASSED ***\033[0m\n\n");
    } else {
        uart_puts("\n\033[31m*** SOME TESTS FAILED ***\033[0m\n\n");
    }
    uart_puts("Test complete. (Ctrl+A, X to exit QEMU)\n");
}
