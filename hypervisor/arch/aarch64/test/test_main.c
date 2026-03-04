#include <stdint.h>

extern void uart_putc(char c);
extern void uart_puts(const char *s);
extern void uart_puthex(uint64_t val);
extern int el2_check_support(void);
extern int el2_init(void);

#define read_sysreg(reg) ({ uint64_t __val; __asm__ volatile ("mrs %0, " #reg : "=r"(__val)); __val; })

static int tests_run = 0, tests_passed = 0;

static void print_result(const char *name, int pass) {
    uart_puts("  ["); uart_puts(pass ? "PASS" : "FAIL"); uart_puts("] "); uart_puts(name); uart_puts("\n");
    tests_run++; if (pass) tests_passed++;
}

static void print_hex(const char *label, uint64_t val) {
    uart_puts("    "); uart_puts(label); uart_puts(": 0x"); uart_puthex(val); uart_puts("\n");
}

void test_main(void) {
    uart_puts("\n============================================\n");
    uart_puts("  QuantaVirt AArch64 Hypervisor Test\n");
    uart_puts("============================================\n");

    uint64_t current_el = read_sysreg(CurrentEL);
    uint64_t el = (current_el >> 2) & 0x3;
    print_hex("CurrentEL", current_el);
    uart_puts("    Running at EL"); uart_putc('0' + el); uart_puts("\n");
    print_result("Running at EL2", el == 2);

    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    print_hex("ID_AA64PFR0_EL1", pfr0);
    print_result("EL2 supported", ((pfr0 >> 8) & 0xF) >= 1);
    print_result("GICv3 sysreg", ((pfr0 >> 24) & 0xF) >= 1);

    int ret = el2_check_support();
    print_result("el2_check_support()", ret == 0);

    if (ret == 0) {
        ret = el2_init();
        print_result("el2_init()", ret == 0);
        uint64_t hcr = read_sysreg(hcr_el2);
        print_hex("HCR_EL2", hcr);
        print_result("HCR_EL2.VM set", (hcr & 1) != 0);
        print_result("HCR_EL2.RW set", (hcr & (1UL << 31)) != 0);
    }

    uart_puts("\n============================================\n");
    uart_puts("  Results: "); uart_putc('0' + tests_passed); uart_puts(" / ");
    uart_putc('0' + tests_run); uart_puts(" passed\n");
    uart_puts("============================================\n");
    uart_puts(tests_passed == tests_run ? "\n*** ALL TESTS PASSED ***\n" : "\n*** SOME TESTS FAILED ***\n");
    uart_puts("\nTest complete. Halting. (Ctrl+A, X to exit QEMU)\n");
}

void *kmalloc(uint64_t size) { (void)size; return 0; }
void kfree(void *ptr) { (void)ptr; }
void *page_alloc(void) { return 0; }
void page_free(void *p) { (void)p; }
void *alloc_pages(uint64_t size, uint64_t align) { (void)size; (void)align; return 0; }
uint64_t virt_to_phys(void *v) { return (uint64_t)v; }
void *phys_to_virt(uint64_t p) { return (void *)p; }
