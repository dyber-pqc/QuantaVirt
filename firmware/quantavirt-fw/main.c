/* ===========================================================================
 * QuantaVirt Hypervisor - Firmware Main Entry
 * File: firmware/quantavirt-fw/main.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Main firmware entry point for QuantaVirt custom firmware.
 *
 * Features:
 *   - Early hardware initialization
 *   - Memory map detection
 *   - ACPI table parsing
 *   - Hypervisor handoff preparation
 *   - Multi-boot protocol support
 * ===========================================================================
 */

#include <stddef.h>
#include <stdint.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Firmware version */
#define QVFW_VERSION_MAJOR 1
#define QVFW_VERSION_MINOR 0
#define QVFW_VERSION_PATCH 0
#define QVFW_VERSION_STRING "1.0.0"

/* Memory regions */
#define CONVENTIONAL_MEM_BASE 0x00000000
#define CONVENTIONAL_MEM_END 0x000A0000
#define VIDEO_MEM_BASE 0x000A0000
#define VIDEO_MEM_END 0x00100000
#define EXTENDED_MEM_BASE 0x00100000

/* BIOS Data Area */
#define BDA_BASE 0x00000400
#define BDA_SIZE 0x00000100

/* EBDA (Extended BIOS Data Area) */
#define EBDA_DEFAULT_BASE 0x0009FC00
#define EBDA_SIZE 0x00000400

/* Firmware reserved area */
#define QVFW_RESERVED_BASE 0x000F0000
#define QVFW_RESERVED_SIZE 0x00010000

/* Stack location */
#define QVFW_STACK_TOP 0x00090000
#define QVFW_STACK_SIZE 0x00010000

/* Hypervisor load address */
#define HYPERVISOR_LOAD_ADDR 0x00100000

/* E820 memory map */
#define E820_MAX_ENTRIES 128
#define E820_TYPE_USABLE 1
#define E820_TYPE_RESERVED 2
#define E820_TYPE_ACPI_RECLAIM 3
#define E820_TYPE_ACPI_NVS 4
#define E820_TYPE_BAD 5

/* Boot protocols */
#define BOOT_PROTOCOL_NONE 0
#define BOOT_PROTOCOL_LINUX 1
#define BOOT_PROTOCOL_MULTIBOOT 2
#define BOOT_PROTOCOL_MULTIBOOT2 3

/* Serial port for debug output */
#define SERIAL_PORT 0x3F8

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* E820 memory map entry */
typedef struct {
    uint64_t base;
    uint64_t length;
    uint32_t type;
    uint32_t attributes;
} __attribute__((packed)) e820_entry_t;

/* Memory map */
typedef struct {
    uint32_t count;
    e820_entry_t entries[E820_MAX_ENTRIES];
} memory_map_t;

/* CPU information */
typedef struct {
    uint32_t vendor[3];
    uint32_t family;
    uint32_t model;
    uint32_t stepping;
    uint32_t features_edx;
    uint32_t features_ecx;
    uint32_t ext_features_ebx;
    uint32_t ext_features_ecx;
    uint8_t brand_string[48];
    uint8_t has_vmx;
    uint8_t has_svm;
    uint8_t has_long_mode;
} cpu_info_t;

/* Firmware context */
typedef struct {
    uint32_t magic;
    uint32_t version;
    cpu_info_t cpu;
    memory_map_t memmap;
    uint64_t total_memory;
    uint32_t acpi_rsdp;
    uint32_t smbios_entry;
    uint32_t boot_protocol;
    uint32_t hypervisor_entry;
    uint32_t cmdline_addr;
    uint32_t initrd_addr;
    uint32_t initrd_size;
    uint8_t pqc_initialized;
    uint8_t measured_boot_enabled;
    uint8_t secure_boot_enabled;
    uint8_t reserved[1];
} __attribute__((packed)) fw_context_t;

/* Global firmware context */
static fw_context_t fw_ctx;

/* ===========================================================================
 * Low-Level I/O
 * ===========================================================================
 */

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static inline void outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint32_t inl(uint16_t port) {
    uint32_t ret;
    __asm__ volatile("inl %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static inline void io_wait(void) { outb(0x80, 0); }

/* ===========================================================================
 * Serial Console
 * ===========================================================================
 */

static void serial_init(void) {
    /* Disable interrupts */
    outb(SERIAL_PORT + 1, 0x00);

    /* Enable DLAB */
    outb(SERIAL_PORT + 3, 0x80);

    /* Set divisor to 1 (115200 baud) */
    outb(SERIAL_PORT + 0, 0x01);
    outb(SERIAL_PORT + 1, 0x00);

    /* 8 bits, no parity, one stop bit */
    outb(SERIAL_PORT + 3, 0x03);

    /* Enable FIFO */
    outb(SERIAL_PORT + 2, 0xC7);

    /* Enable IRQs, RTS/DSR set */
    outb(SERIAL_PORT + 4, 0x0B);
}

static int serial_tx_ready(void) { return inb(SERIAL_PORT + 5) & 0x20; }

static void serial_putc(char c) {
    while (!serial_tx_ready())
        ;
    outb(SERIAL_PORT, c);
}

static void serial_puts(const char *s) {
    while (*s) {
        if (*s == '\n') {
            serial_putc('\r');
        }
        serial_putc(*s++);
    }
}

static void serial_puthex(uint32_t val, int digits) {
    static const char hex[] = "0123456789ABCDEF";
    for (int i = digits - 1; i >= 0; i--) {
        serial_putc(hex[(val >> (i * 4)) & 0xF]);
    }
}

static void serial_putdec(uint32_t val) {
    char buf[12];
    int i = 0;

    if (val == 0) {
        serial_putc('0');
        return;
    }

    while (val > 0) {
        buf[i++] = '0' + (val % 10);
        val /= 10;
    }

    while (i > 0) {
        serial_putc(buf[--i]);
    }
}

/* ===========================================================================
 * CPUID
 * ===========================================================================
 */

static void cpuid(uint32_t leaf, uint32_t *eax, uint32_t *ebx, uint32_t *ecx,
                  uint32_t *edx) {
    __asm__ volatile("cpuid"
                     : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                     : "a"(leaf), "c"(0));
}

static void cpuid_ext(uint32_t leaf, uint32_t subleaf, uint32_t *eax,
                      uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
    __asm__ volatile("cpuid"
                     : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                     : "a"(leaf), "c"(subleaf));
}

static void detect_cpu(cpu_info_t *cpu) {
    uint32_t eax, ebx, ecx, edx;

    /* Get vendor string */
    cpuid(0, &eax, &cpu->vendor[0], &cpu->vendor[2], &cpu->vendor[1]);

    /* Get family/model/stepping */
    cpuid(1, &eax, &ebx, &ecx, &edx);
    cpu->stepping = eax & 0xF;
    cpu->model = (eax >> 4) & 0xF;
    cpu->family = (eax >> 8) & 0xF;

    if (cpu->family == 0xF) {
        cpu->family += (eax >> 20) & 0xFF;
    }
    if (cpu->family >= 6) {
        cpu->model += ((eax >> 16) & 0xF) << 4;
    }

    cpu->features_edx = edx;
    cpu->features_ecx = ecx;

    /* Check for VMX (Intel) */
    cpu->has_vmx = (ecx & (1 << 5)) ? 1 : 0;

    /* Check for extended features */
    cpuid_ext(7, 0, &eax, &ebx, &ecx, &edx);
    cpu->ext_features_ebx = ebx;
    cpu->ext_features_ecx = ecx;

    /* Check for SVM (AMD) */
    cpuid(0x80000001, &eax, &ebx, &ecx, &edx);
    cpu->has_svm = (ecx & (1 << 2)) ? 1 : 0;
    cpu->has_long_mode = (edx & (1 << 29)) ? 1 : 0;

    /* Get brand string */
    uint32_t max_ext;
    cpuid(0x80000000, &max_ext, &ebx, &ecx, &edx);

    if (max_ext >= 0x80000004) {
        uint32_t *brand = (uint32_t *)cpu->brand_string;
        cpuid(0x80000002, &brand[0], &brand[1], &brand[2], &brand[3]);
        cpuid(0x80000003, &brand[4], &brand[5], &brand[6], &brand[7]);
        cpuid(0x80000004, &brand[8], &brand[9], &brand[10], &brand[11]);
    }
}

/* ===========================================================================
 * Memory Detection
 * ===========================================================================
 */

/* Detect memory using E820 BIOS call (real mode) */
static int detect_e820_memory(memory_map_t *map) {
    /* In a real implementation, this would call INT 15h, AX=E820h */
    /* For now, we set up a basic memory map */

    map->count = 0;

    /* Conventional memory: 0-640KB */
    map->entries[map->count].base = 0;
    map->entries[map->count].length = 0x9FC00;
    map->entries[map->count].type = E820_TYPE_USABLE;
    map->entries[map->count].attributes = 1;
    map->count++;

    /* EBDA: 639KB-640KB */
    map->entries[map->count].base = 0x9FC00;
    map->entries[map->count].length = 0x400;
    map->entries[map->count].type = E820_TYPE_RESERVED;
    map->entries[map->count].attributes = 1;
    map->count++;

    /* Video memory and ROM: 640KB-1MB */
    map->entries[map->count].base = 0xA0000;
    map->entries[map->count].length = 0x60000;
    map->entries[map->count].type = E820_TYPE_RESERVED;
    map->entries[map->count].attributes = 1;
    map->count++;

    /* Extended memory: 1MB-end (assume 128MB for now) */
    map->entries[map->count].base = 0x100000;
    map->entries[map->count].length = 0x07F00000; /* 127MB */
    map->entries[map->count].type = E820_TYPE_USABLE;
    map->entries[map->count].attributes = 1;
    map->count++;

    return 0;
}

static uint64_t calculate_total_memory(memory_map_t *map) {
    uint64_t total = 0;

    for (uint32_t i = 0; i < map->count; i++) {
        if (map->entries[i].type == E820_TYPE_USABLE) {
            total += map->entries[i].length;
        }
    }

    return total;
}

/* ===========================================================================
 * ACPI Detection
 * ===========================================================================
 */

/* RSDP signature */
#define RSDP_SIGNATURE 0x2052545020445352ULL /* "RSD PTR " */

typedef struct {
    uint64_t signature;
    uint8_t checksum;
    uint8_t oem_id[6];
    uint8_t revision;
    uint32_t rsdt_address;
    /* ACPI 2.0+ fields */
    uint32_t length;
    uint64_t xsdt_address;
    uint8_t extended_checksum;
    uint8_t reserved[3];
} __attribute__((packed)) acpi_rsdp_t;

static uint32_t find_rsdp(void) {
    /* Search EBDA */
    uint16_t ebda_seg = *(uint16_t *)0x40E;
    uint32_t ebda_addr = (uint32_t)ebda_seg << 4;

    for (uint32_t addr = ebda_addr; addr < ebda_addr + 1024; addr += 16) {
        if (*(uint64_t *)addr == RSDP_SIGNATURE) {
            return addr;
        }
    }

    /* Search BIOS ROM area */
    for (uint32_t addr = 0xE0000; addr < 0x100000; addr += 16) {
        if (*(uint64_t *)addr == RSDP_SIGNATURE) {
            return addr;
        }
    }

    return 0;
}

/* ===========================================================================
 * SMBIOS Detection
 * ===========================================================================
 */

#define SMBIOS_ANCHOR 0x5F4D535F  /* "_SM_" */
#define SMBIOS3_ANCHOR 0x334D535F /* "_SM3" */

static uint32_t find_smbios(void) {
    /* Search for SMBIOS entry point in ROM area */
    for (uint32_t addr = 0xF0000; addr < 0x100000; addr += 16) {
        uint32_t sig = *(uint32_t *)addr;
        if (sig == SMBIOS_ANCHOR || sig == SMBIOS3_ANCHOR) {
            return addr;
        }
    }

    return 0;
}

/* ===========================================================================
 * PIC Initialization
 * ===========================================================================
 */

static void pic_init(void) {
    /* ICW1: Start initialization sequence */
    outb(0x20, 0x11);
    outb(0xA0, 0x11);
    io_wait();

    /* ICW2: Vector offsets */
    outb(0x21, 0x20); /* Master: IRQ 0-7 -> INT 0x20-0x27 */
    outb(0xA1, 0x28); /* Slave: IRQ 8-15 -> INT 0x28-0x2F */
    io_wait();

    /* ICW3: Cascade configuration */
    outb(0x21, 0x04); /* Master: Slave on IRQ2 */
    outb(0xA1, 0x02); /* Slave: Cascade identity */
    io_wait();

    /* ICW4: 8086 mode */
    outb(0x21, 0x01);
    outb(0xA1, 0x01);
    io_wait();

    /* Mask all interrupts */
    outb(0x21, 0xFF);
    outb(0xA1, 0xFF);
}

/* ===========================================================================
 * External Functions (implemented in other files)
 * ===========================================================================
 */

extern int pqc_early_init(void);
extern int measured_boot_init(fw_context_t *ctx);
extern int secure_loader_init(fw_context_t *ctx);
extern int secure_load_hypervisor(fw_context_t *ctx, uint32_t load_addr);

/* ===========================================================================
 * Firmware Main Entry
 * ===========================================================================
 */

void __attribute__((noreturn)) fw_main(void) {
    /* Initialize serial console first for debug output */
    serial_init();

    serial_puts("\n\n");
    serial_puts("========================================\n");
    serial_puts("QuantaVirt Firmware v" QVFW_VERSION_STRING "\n");
    serial_puts("========================================\n\n");

    /* Initialize firmware context */
    fw_ctx.magic = 0x51564657; /* "QVFW" */
    fw_ctx.version = (QVFW_VERSION_MAJOR << 16) | (QVFW_VERSION_MINOR << 8) |
                     QVFW_VERSION_PATCH;

    /* Initialize PIC */
    serial_puts("[INIT] Initializing PIC...\n");
    pic_init();

    /* Detect CPU */
    serial_puts("[INIT] Detecting CPU...\n");
    detect_cpu(&fw_ctx.cpu);

    serial_puts("  Vendor: ");
    serial_puts((char *)fw_ctx.cpu.vendor);
    serial_puts("\n");

    serial_puts("  Brand: ");
    serial_puts((char *)fw_ctx.cpu.brand_string);
    serial_puts("\n");

    serial_puts("  Family: ");
    serial_putdec(fw_ctx.cpu.family);
    serial_puts(" Model: ");
    serial_putdec(fw_ctx.cpu.model);
    serial_puts(" Stepping: ");
    serial_putdec(fw_ctx.cpu.stepping);
    serial_puts("\n");

    if (fw_ctx.cpu.has_vmx) {
        serial_puts("  Virtualization: Intel VT-x\n");
    } else if (fw_ctx.cpu.has_svm) {
        serial_puts("  Virtualization: AMD-V\n");
    } else {
        serial_puts("  WARNING: No hardware virtualization support!\n");
    }

    if (fw_ctx.cpu.has_long_mode) {
        serial_puts("  64-bit: Supported\n");
    }

    /* Detect memory */
    serial_puts("[INIT] Detecting memory...\n");
    detect_e820_memory(&fw_ctx.memmap);
    fw_ctx.total_memory = calculate_total_memory(&fw_ctx.memmap);

    serial_puts("  Total usable: ");
    serial_putdec((uint32_t)(fw_ctx.total_memory / (1024 * 1024)));
    serial_puts(" MB\n");

    serial_puts("  Memory map entries: ");
    serial_putdec(fw_ctx.memmap.count);
    serial_puts("\n");

    /* Find ACPI tables */
    serial_puts("[INIT] Searching for ACPI...\n");
    fw_ctx.acpi_rsdp = find_rsdp();
    if (fw_ctx.acpi_rsdp) {
        serial_puts("  RSDP found at 0x");
        serial_puthex(fw_ctx.acpi_rsdp, 8);
        serial_puts("\n");
    } else {
        serial_puts("  ACPI not found\n");
    }

    /* Find SMBIOS */
    serial_puts("[INIT] Searching for SMBIOS...\n");
    fw_ctx.smbios_entry = find_smbios();
    if (fw_ctx.smbios_entry) {
        serial_puts("  SMBIOS found at 0x");
        serial_puthex(fw_ctx.smbios_entry, 8);
        serial_puts("\n");
    }

    /* Initialize post-quantum cryptography */
    serial_puts("[INIT] Initializing PQC subsystem...\n");
    if (pqc_early_init() == 0) {
        fw_ctx.pqc_initialized = 1;
        serial_puts("  PQC initialized\n");
    } else {
        serial_puts("  PQC initialization failed\n");
    }

    /* Initialize measured boot */
    serial_puts("[INIT] Initializing measured boot...\n");
    if (measured_boot_init(&fw_ctx) == 0) {
        fw_ctx.measured_boot_enabled = 1;
        serial_puts("  Measured boot enabled\n");
    } else {
        serial_puts("  Measured boot not available\n");
    }

    /* Initialize secure loader */
    serial_puts("[INIT] Initializing secure loader...\n");
    if (secure_loader_init(&fw_ctx) == 0) {
        fw_ctx.secure_boot_enabled = 1;
        serial_puts("  Secure boot enabled\n");
    } else {
        serial_puts("  Secure boot not available\n");
    }

    /* Load hypervisor */
    serial_puts("\n[BOOT] Loading hypervisor...\n");

    if (secure_load_hypervisor(&fw_ctx, HYPERVISOR_LOAD_ADDR) != 0) {
        serial_puts("FATAL: Failed to load hypervisor!\n");
        goto halt;
    }

    serial_puts("[BOOT] Hypervisor loaded at 0x");
    serial_puthex(HYPERVISOR_LOAD_ADDR, 8);
    serial_puts("\n");

    /* Transfer control to hypervisor */
    serial_puts("[BOOT] Transferring control to hypervisor...\n\n");

    /* Jump to hypervisor entry point */
    typedef void (*hypervisor_entry_t)(fw_context_t *);
    hypervisor_entry_t entry = (hypervisor_entry_t)fw_ctx.hypervisor_entry;

    if (entry) {
        entry(&fw_ctx);
    }

halt:
    serial_puts("\nSystem halted.\n");

    /* Halt the CPU */
    while (1) {
        __asm__ volatile("cli; hlt");
    }
}

/* ===========================================================================
 * Entry Point (called from assembly startup code)
 * ===========================================================================
 */

void __attribute__((section(".entry"))) _start(void) {
    /* Set up stack */
    __asm__ volatile("movl %0, %%esp\n"
                     "movl %%esp, %%ebp\n"
                     :
                     : "i"(QVFW_STACK_TOP));

    /* Clear BSS */
    extern char __bss_start[], __bss_end[];
    for (char *p = __bss_start; p < __bss_end; p++) {
        *p = 0;
    }

    /* Call main firmware code */
    fw_main();
}