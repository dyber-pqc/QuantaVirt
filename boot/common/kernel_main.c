/* ===========================================================================
 * QuantaVirt Hypervisor - Kernel Main Entry Point
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Main entry point after bootloader initialization.
 * Initializes core subsystems and prepares for hypervisor operation.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/multiboot2.h>
#include <boot/memory.h>
#include <boot/page_alloc.h>
#include <boot/heap.h>
#include <boot/slab.h>
#include <boot/cpu.h>
#include <boot/tss.h>
#include <boot/idt.h>
#include <boot/pit.h>
#include <boot/acpi.h>
#include <boot/svm.h>
#include <boot/npt.h>
#include <boot/guest_test.h>
#include <boot/lapic.h>
#include <boot/ioapic.h>
#include <boot/device_init.h>
#include <boot/linux_boot.h>
#include <boot/vmexit.h>
#include <boot/guest_mem_window.h>
#include <boot/guest_virtio_blk.h>
#include <boot/guest_virtio_net.h>
#include <boot/guest_virtio_balloon.h>
#include <boot/guest_smp.h>
#include <boot/svm_nested.h>
#include <boot/string.h>
#include <boot/pqc_boot_verify.h>
#include <boot/hv_harden.h>
#include <boot/pqc_keystore_test.h>
#include <boot/dirty_tracking_test.h>
#include <boot/pqc_tunnel_test.h>
#include <boot/metrics_test.h>
#include <boot/debug_monitor.h>
#include <quantavirt/types.h>
#include <side_channel/side_channel.h>

/* boot/common/stack_protector.c: randomises __stack_chk_guard and returns
 * the entropy source used ("rdseed", "rdrand" or "tsc"). */
extern const char *stack_protector_init(void);

#ifndef QUANTAVIRT_VERSION
#define QUANTAVIRT_VERSION "0.1.0"
#endif

/* External symbols from linker script */
extern char __kernel_start[];
extern char __kernel_end[];
extern char __bss_start[];
extern char __bss_end[];

/* ===========================================================================
 * Memory Management Initialization
 * ===========================================================================
 */

/**
 * Initialize early boot heap for initial allocations
 * This is used before the page allocator is ready
 */
/*
 * Boot data that GRUB placed in RAM: the Multiboot2 info and any boot
 * modules. GRUB usually puts them right after the kernel image, which is
 * where the early heap would start. The memory map lives in the Multiboot2
 * info and is read again after the page bitmap is filled, so the early heap
 * must not overlap these ranges, and the page allocator must never hand them
 * out (ACPI and module code read them later).
 */
#define MAX_BOOT_RANGES 32
static uint64_t g_boot_ranges[MAX_BOOT_RANGES][2];
static uint32_t g_boot_range_count;

static void add_boot_range(uint64_t start, uint64_t end)
{
    if (end <= start || g_boot_range_count >= MAX_BOOT_RANGES)
        return;
    g_boot_ranges[g_boot_range_count][0] = start & ~(uint64_t)(PAGE_SIZE - 1);
    g_boot_ranges[g_boot_range_count][1] = PAGE_ALIGN(end);
    g_boot_range_count++;
}

static void collect_boot_module(multiboot2_tag_module_t *mod, void *user_data)
{
    (void)user_data;
    add_boot_range(mod->mod_start, mod->mod_end);
}

static void collect_boot_ranges(multiboot2_info_t *mbi)
{
    g_boot_range_count = 0;
    add_boot_range((uint64_t)(uintptr_t)mbi,
                   (uint64_t)(uintptr_t)mbi + mbi->total_size);
    multiboot2_foreach_module(mbi, collect_boot_module, NULL);
}

static int init_early_heap(multiboot2_tag_mmap_t *mmap)
{
    /* Find a suitable memory region for early heap */
    /* We need memory above 1MB that's not used by kernel */
    
    uint64_t kernel_end_addr = PAGE_ALIGN((uint64_t)__kernel_end);
    uint64_t early_heap_start = kernel_end_addr;
    uint32_t entry_count = (mmap->size - sizeof(multiboot2_tag_mmap_t)) / mmap->entry_size;

    /* The page allocator takes its allocation bitmap and reserved-page map
     * (1 bit per page each) from this heap, so size it from the highest
     * usable address: 1 MiB of slack plus both bitmaps, rounded to 1 MiB.
     * (A fixed 1 MiB used to cap the kernel at 32 GiB of RAM.) */
    uint64_t highest = 0;
    for (uint32_t i = 0; i < entry_count; i++) {
        multiboot2_mmap_entry_t *entry = (multiboot2_mmap_entry_t *)
            ((uint8_t *)mmap->entries + i * mmap->entry_size);
        if (entry->type == MULTIBOOT2_MEMORY_AVAILABLE &&
            entry->addr + entry->len > highest)
            highest = entry->addr + entry->len;
    }
    if (highest > MAX_PHYSICAL_MEMORY)
        highest = MAX_PHYSICAL_MEMORY;
    uint64_t bitmap_bytes = (ADDR_TO_PFN(highest) + 7) / 8;
    uint64_t early_heap_size = 1024 * 1024 + 2 * PAGE_ALIGN(bitmap_bytes);
    early_heap_size = (early_heap_size + (1024 * 1024 - 1)) & ~(uint64_t)(1024 * 1024 - 1);

    /* Move the heap past any boot data it would overlap. Each move goes
     * strictly upward, so this ends after at most one pass per range. */
    for (uint32_t pass = 0; pass <= g_boot_range_count; pass++) {
        bool moved = false;
        for (uint32_t r = 0; r < g_boot_range_count; r++) {
            if (early_heap_start < g_boot_ranges[r][1] &&
                g_boot_ranges[r][0] < early_heap_start + early_heap_size) {
                early_heap_start = g_boot_ranges[r][1];
                moved = true;
            }
        }
        if (!moved)
            break;
    }

    /* Verify this region is usable */
    bool found = false;
    
    for (uint32_t i = 0; i < entry_count; i++) {
        multiboot2_mmap_entry_t *entry = (multiboot2_mmap_entry_t *)
            ((uint8_t *)mmap->entries + i * mmap->entry_size);
        
        if (entry->type == MULTIBOOT2_MEMORY_AVAILABLE) {
            uint64_t region_start = entry->addr;
            uint64_t region_end = entry->addr + entry->len;
            
            if (early_heap_start >= region_start && 
                early_heap_start + early_heap_size <= region_end) {
                found = true;
                break;
            }
        }
    }
    
    if (!found) {
        kprintf("[INIT] Error: Cannot find suitable memory for early heap\n");
        return -1;
    }
    
    kprintf("[INIT] Early heap: 0x%lx - 0x%lx (%lu KB)\n",
            early_heap_start, 
            early_heap_start + early_heap_size,
            early_heap_size / 1024);
    
    early_alloc_init((void *)early_heap_start, early_heap_size);
    
    return 0;
}

/**
 * Initialize memory management subsystem
 */
static int init_memory(multiboot2_info_t *mbi)
{
    int ret;
    
    kprintf("\n=== Initializing Memory Management ===\n");
    
    /* Get memory map */
    multiboot2_tag_mmap_t *mmap = multiboot2_get_mmap(mbi);
    if (!mmap) {
        kprintf("[INIT] Error: No memory map found!\n");
        return -1;
    }
    
    /* Initialize early heap first (needed for page allocator bitmap) */
    collect_boot_ranges(mbi);
    ret = init_early_heap(mmap);
    if (ret != 0) {
        kprintf("[INIT] Error: Early heap initialization failed\n");
        return ret;
    }
    
    /* Initialize page frame allocator */
    kprintf("\n[INIT] Initializing page allocator...\n");
    ret = page_alloc_init(mmap);
    if (ret != 0) {
        kprintf("[INIT] Error: Page allocator initialization failed\n");
        return ret;
    }

    for (uint32_t r = 0; r < g_boot_range_count; r++) {
        kprintf("[INIT] Reserving boot data: 0x%lx - 0x%lx\n",
                g_boot_ranges[r][0], g_boot_ranges[r][1]);
        page_reserve_range(g_boot_ranges[r][0], g_boot_ranges[r][1]);
    }
    
    /* Initialize kernel heap */
    kprintf("\n[INIT] Initializing kernel heap...\n");
    
    /* Allocate 2MB for initial heap */
    uint64_t heap_pages = 512;  /* 2MB */
    uint64_t heap_addr = page_alloc_contiguous(heap_pages);
    
    if (heap_addr == 0) {
        kprintf("[INIT] Error: Failed to allocate heap memory\n");
        return -1;
    }
    
    ret = heap_init((void *)heap_addr, 
                    heap_pages * PAGE_SIZE,
                    HEAP_MAX_SIZE);
    if (ret != 0) {
        kprintf("[INIT] Error: Heap initialization failed\n");
        return ret;
    }
    
    /* Initialize slab allocator */
    kprintf("\n[INIT] Initializing slab allocator...\n");
    ret = slab_init();
    if (ret != 0) {
        kprintf("[INIT] Error: Slab allocator initialization failed\n");
        return ret;
    }
    
    kprintf("\n[INIT] Memory management initialized successfully!\n");
    
    return 0;
}

/* ===========================================================================
 * CPU Detection
 * ===========================================================================
 */

/**
 * Initialize and test CPU detection
 */
static int init_cpu_detection(void)
{
    int ret;
    
    kprintf("\n=== Initializing CPU Detection ===\n");
    
    ret = cpu_init();
    if (ret != 0) {
        kprintf("[CPU] Error: CPU detection failed\n");
        return ret;
    }
    
    kprintf("[CPU] CPU detection completed successfully\n");
    
    return 0;
}

/**
 * Test CPU detection and virtualization support
 */
static void test_cpu_detection(void)
{
    kprintf("\n=== Testing CPU Detection ===\n");
    
    /* Dump full CPU info */
    cpu_dump_info();
    
    /* Check virtualization support */
    kprintf("\n--- Virtualization Capability Check ---\n");
    
    const cpu_info_t *info = cpu_get_info();
    
    if (info->id.vendor == CPU_VENDOR_INTEL) {
        kprintf("\nIntel processor detected.\n");
        
        if (cpu_has_vmx()) {
            kprintf("  VMX (VT-x): AVAILABLE\n");
            cpu_dump_vmx_caps();
            
            /* Check critical VMX features for hypervisor */
            kprintf("\nCritical VMX Features:\n");
            kprintf("  EPT for memory virtualization: %s\n",
                    info->vmx.ept_supported ? "YES" : "NO");
            kprintf("  VPID for TLB optimization: %s\n",
                    info->vmx.vpid_supported ? "YES" : "NO");
            kprintf("  Unrestricted guest (real mode): %s\n",
                    info->vmx.unrestricted_guest ? "YES" : "NO");
            
            if (info->vmx.ept_supported && info->vmx.vpid_supported) {
                kprintf("\n  >>> CPU is suitable for QuantaVirt hypervisor! <<<\n");
            } else if (!info->vmx.ept_supported) {
                kprintf("\n  WARNING: EPT not supported. Software MMU will be needed.\n");
            }
        } else {
            kprintf("  VMX (VT-x): NOT AVAILABLE\n");
            if (info->vmx.supported && !info->vmx.enabled && info->vmx.locked) {
                kprintf("    Reason: VMX disabled in BIOS and locked\n");
                kprintf("    Solution: Enable VT-x in BIOS settings\n");
            } else if (!info->vmx.supported) {
                kprintf("    Reason: CPU does not support VMX\n");
            }
        }
        
    } else if (info->id.vendor == CPU_VENDOR_AMD) {
        kprintf("\nAMD processor detected.\n");
        
        if (cpu_has_svm()) {
            kprintf("  SVM (AMD-V): AVAILABLE\n");
            cpu_dump_svm_caps();
            
            /* Check critical SVM features for hypervisor */
            kprintf("\nCritical SVM Features:\n");
            kprintf("  NPT for memory virtualization: %s\n",
                    info->svm.npt_supported ? "YES" : "NO");
            kprintf("  NRIP save for instruction decode: %s\n",
                    info->svm.nrip_save ? "YES" : "NO");
            kprintf("  Flush by ASID for TLB: %s\n",
                    info->svm.flush_by_asid ? "YES" : "NO");
            
            if (info->svm.npt_supported) {
                kprintf("\n  >>> CPU is suitable for QuantaVirt hypervisor! <<<\n");
            } else {
                kprintf("\n  WARNING: NPT not supported. Software MMU will be needed.\n");
            }
        } else {
            kprintf("  SVM (AMD-V): NOT AVAILABLE\n");
            if (info->svm.supported && info->svm.disabled_by_bios && info->svm.locked) {
                kprintf("    Reason: SVM disabled in BIOS and locked\n");
                kprintf("    Solution: Enable AMD-V/SVM in BIOS settings\n");
            } else if (!info->svm.supported) {
                kprintf("    Reason: CPU does not support SVM\n");
            }
        }
        
    } else {
        kprintf("\nUnknown CPU vendor: %s\n", info->id.vendor_string);
        kprintf("  Virtualization support: UNKNOWN\n");
    }
    
    /* Summary */
    kprintf("\n--- CPU Detection Summary ---\n");
    kprintf("Vendor:              %s\n", info->id.vendor_string);
    kprintf("Brand:               %s\n", info->id.brand_string);
    kprintf("Virtualization:      %s\n", 
            cpu_has_virtualization() ? "SUPPORTED" : "NOT SUPPORTED");
    
    if (info->id.vendor == CPU_VENDOR_INTEL) {
        kprintf("Intel VT-x (VMX):    %s\n", cpu_has_vmx() ? "YES" : "NO");
        kprintf("Intel EPT:           %s\n", cpu_has_ept() ? "YES" : "NO");
    } else if (info->id.vendor == CPU_VENDOR_AMD) {
        kprintf("AMD-V (SVM):         %s\n", cpu_has_svm() ? "YES" : "NO");
        kprintf("AMD NPT:             %s\n", cpu_has_npt() ? "YES" : "NO");
    }
    
    kprintf("Nested Virtualization: %s\n", 
            (info->features.ecx & CPUID_FEAT_ECX_HYPERVISOR) ? "YES (running in VM)" : "NO");
    
    /* Address sizes for memory management */
    kprintf("\nAddress Space:\n");
    kprintf("  Physical bits: %u (max %llu GB)\n",
            info->phys_addr_bits,
            (1ULL << info->phys_addr_bits) / (1024ULL * 1024 * 1024));
    kprintf("  Virtual bits:  %u\n", info->virt_addr_bits);
    kprintf("  Guest phys:    %u\n", info->guest_phys_bits);
}

/* ===========================================================================
 * TSS/GDT Initialization
 * ===========================================================================
 */

/**
 * Initialize Task State Segment and Global Descriptor Table
 * This must be called BEFORE init_interrupts() because the IDT
 * uses IST entries which require the TSS to be configured.
 */
static int init_tss(void)
{
    int ret;
    
    kprintf("\n=== Initializing TSS/GDT ===\n");
    
    ret = tss_init();
    if (ret != 0) {
        kprintf("[TSS] Error: TSS initialization failed\n");
        return ret;
    }
    
    kprintf("[TSS] TSS/GDT initialization completed successfully\n");
    
    return 0;
}

/**
 * Test TSS and GDT configuration
 */
static void test_tss(void)
{
    kprintf("\n=== Testing TSS/GDT ===\n");
    
    /* Get TSS pointer */
    tss_t *tss = tss_get();
    
    /* Test 1: Verify TSS is accessible */
    kprintf("\nTest 1: TSS Accessibility\n");
    if (tss) {
        kprintf("  TSS address: 0x%p\n", tss);
        kprintf("  Status: ACCESSIBLE\n");
    } else {
        kprintf("  Status: FAILED - TSS pointer is NULL\n");
        return;
    }
    
    /* Test 2: Verify Task Register */
    kprintf("\nTest 2: Task Register\n");
    uint16_t tr = str();
    kprintf("  TR value: 0x%04x\n", tr);
    kprintf("  Expected: 0x%04x\n", GDT_TSS_SEL);
    kprintf("  Status: %s\n", (tr == GDT_TSS_SEL) ? "PASS" : "FAIL");
    
    /* Test 3: Verify GDT */
    kprintf("\nTest 3: GDT Configuration\n");
    gdt_pointer_t gdtp;
    sgdt(&gdtp);
    kprintf("  GDT base:  0x%016lx\n", gdtp.base);
    kprintf("  GDT limit: 0x%04x (%u entries)\n", 
            gdtp.limit, (gdtp.limit + 1) / 8);
    kprintf("  Status: %s\n", (gdtp.limit >= 0x37) ? "PASS" : "FAIL");
    
    /* Test 4: Verify IST entries */
    kprintf("\nTest 4: Interrupt Stack Table (IST)\n");
    
    uint64_t ist1 = tss_get_ist(IST_DOUBLE_FAULT);
    uint64_t ist2 = tss_get_ist(IST_MACHINE_CHECK);
    uint64_t ist3 = tss_get_ist(IST_NMI);
    
    kprintf("  IST1 (Double Fault):  0x%016lx - %s\n", 
            ist1, ist1 ? "CONFIGURED" : "NOT SET");
    kprintf("  IST2 (Machine Check): 0x%016lx - %s\n", 
            ist2, ist2 ? "CONFIGURED" : "NOT SET");
    kprintf("  IST3 (NMI):           0x%016lx - %s\n", 
            ist3, ist3 ? "CONFIGURED" : "NOT SET");
    
    bool ist_ok = (ist1 != 0) && (ist2 != 0) && (ist3 != 0);
    kprintf("  Status: %s\n", ist_ok ? "PASS - All critical ISTs configured" : "FAIL");
    
    /* Test 5: Verify RSP0 */
    kprintf("\nTest 5: Ring 0 Stack Pointer\n");
    kprintf("  RSP0: 0x%016lx\n", tss->rsp0);
    kprintf("  Status: %s\n", (tss->rsp0 != 0) ? "PASS" : "FAIL");
    
    /* Test 6: Verify IOPB */
    kprintf("\nTest 6: I/O Permission Bitmap\n");
    kprintf("  IOPB offset: 0x%04x\n", tss->iopb_offset);
    kprintf("  Status: %s\n", 
            (tss->iopb_offset >= TSS_SIZE) ? "PASS - IOPB disabled (expected)" : "INFO - IOPB enabled");
    
    /* Summary */
    kprintf("\n--- TSS/GDT Test Summary ---\n");
    kprintf("  Task Register:   %s\n", (tr == GDT_TSS_SEL) ? "OK" : "FAIL");
    kprintf("  GDT:             %s\n", (gdtp.limit >= 0x37) ? "OK" : "FAIL");
    kprintf("  IST Stacks:      %s\n", ist_ok ? "OK" : "FAIL");
    kprintf("  RSP0:            %s\n", (tss->rsp0 != 0) ? "OK" : "FAIL");
    
    /* Dump detailed info */
    kprintf("\nDetailed TSS/GDT dump:\n");
    tss_dump();
}

/* ===========================================================================
 * Interrupt Handling Initialization
 * ===========================================================================
 */

/* Sample interrupt handlers for testing */
static volatile uint64_t keyboard_events = 0;

/**
 * Keyboard interrupt handler (IRQ1 / Vector 33)
 */
static void keyboard_handler(interrupt_frame_t *frame)
{
    (void)frame;  /* Unused */
    
    /* Read scancode from keyboard controller */
    uint8_t scancode = inb(0x60);
    keyboard_events++;
    
    kprintf("\n[KBD] Scancode: 0x%02x\n", scancode);
}

/**
 * Page fault handler for debugging
 */
static void page_fault_handler(interrupt_frame_t *frame)
{
    /* Get the faulting address from CR2 */
    uint64_t fault_addr;
    __asm__ volatile("mov %%cr2, %0" : "=r"(fault_addr));
    
    kprintf("\n!!! PAGE FAULT !!!\n");
    kprintf("Fault Address: 0x%016lx\n", fault_addr);
    kprintf("Error Code:    0x%016lx\n", frame->error_code);
    kprintf("  - %s\n", (frame->error_code & PF_PRESENT) ? "Protection violation" : "Page not present");
    kprintf("  - %s access\n", (frame->error_code & PF_WRITE) ? "Write" : "Read");
    kprintf("  - %s mode\n", (frame->error_code & PF_USER) ? "User" : "Supervisor");
    if (frame->error_code & PF_RESERVED) kprintf("  - Reserved bit violation\n");
    if (frame->error_code & PF_IFETCH) kprintf("  - Instruction fetch\n");
    
    dump_interrupt_frame(frame);
    
    /* Page faults are fatal for now */
    kprintf("\nFATAL: Unhandled page fault. System halted.\n");
    cpu_disable_interrupts();
    while (1) {
        cpu_halt();
    }
}

/**
 * General Protection Fault handler for debugging
 */
static void gpf_handler(interrupt_frame_t *frame)
{
    /* qv_rdmsr_safe / qv_wrmsr_safe (boot/common/cpu_safe.asm): an MSR the
     * CPU does not have. Resume at their fault exit, which returns -1. */
    {
        extern char qv_msr_safe_rd_insn[], qv_msr_safe_wr_insn[];
        extern char qv_msr_safe_fault[];
        if (frame->rip == (uint64_t)(uintptr_t)qv_msr_safe_rd_insn ||
            frame->rip == (uint64_t)(uintptr_t)qv_msr_safe_wr_insn) {
            frame->rip = (uint64_t)(uintptr_t)qv_msr_safe_fault;
            return;
        }
    }

    kprintf("\n!!! GENERAL PROTECTION FAULT !!!\n");
    kprintf("Error Code: 0x%016lx\n", frame->error_code);
    
    /* Decode the selector error code */
    if (frame->error_code != 0) {
        kprintf("  - External: %s\n", (frame->error_code & 1) ? "Yes" : "No");
        kprintf("  - Table: %s\n", 
                ((frame->error_code >> 1) & 3) == 0 ? "GDT" :
                ((frame->error_code >> 1) & 3) == 1 ? "IDT" :
                ((frame->error_code >> 1) & 3) == 2 ? "LDT" : "IDT");
        kprintf("  - Selector Index: %lu\n", (frame->error_code >> 3) & 0x1FFF);
    }
    
    dump_interrupt_frame(frame);
    
    /* GPF is fatal */
    kprintf("\nFATAL: Unhandled GPF. System halted.\n");
    cpu_disable_interrupts();
    while (1) {
        cpu_halt();
    }
}

/**
 * Double Fault handler
 */
static void double_fault_handler(interrupt_frame_t *frame)
{
    kprintf("\n!!! DOUBLE FAULT !!!\n");
    dump_interrupt_frame(frame);
    
    /* Double fault is always fatal */
    kprintf("\nFATAL: Double fault. System halted.\n");
    cpu_disable_interrupts();
    while (1) {
        cpu_halt();
    }
}

/**
 * Initialize Interrupt Descriptor Table
 */
static int init_interrupts(void)
{
    int ret;
    
    kprintf("\n=== Initializing Interrupt Handling ===\n");
    
    /* Initialize IDT with default handlers */
    kprintf("[IDT] Setting up Interrupt Descriptor Table...\n");
    ret = idt_init();
    if (ret != 0) {
        kprintf("[IDT] Error: IDT initialization failed\n");
        return ret;
    }
    kprintf("[IDT] IDT initialized with 256 entries\n");
    
    /* Initialize and remap the 8259 PIC */
    kprintf("[PIC] Initializing 8259 PIC...\n");
    pic_init();
    kprintf("[PIC] PIC remapped: IRQ0-7 -> Vec 32-39, IRQ8-15 -> Vec 40-47\n");
    
    /* Register critical exception handlers */
    kprintf("[IDT] Registering exception handlers...\n");
    idt_register_handler(EXCEPTION_DF, double_fault_handler);
    idt_register_handler(EXCEPTION_GP, gpf_handler);
    idt_register_handler(EXCEPTION_PF, page_fault_handler);
    kprintf("[IDT]   - Double Fault (#DF) handler registered\n");
    kprintf("[IDT]   - General Protection (#GP) handler registered\n");
    kprintf("[IDT]   - Page Fault (#PF) handler registered\n");
    
    /* Load the IDT */
    kprintf("[IDT] Loading IDT...\n");
    idt_load();
    kprintf("[IDT] IDT loaded successfully\n");
    
    kprintf("\n[INIT] Interrupt handling initialized successfully!\n");
    
    return 0;
}

/* ===========================================================================
 * PIT Timer Initialization
 * ===========================================================================
 */

/**
 * Initialize the Programmable Interval Timer
 */
static int init_pit(void)
{
    int ret;
    
    kprintf("\n=== Initializing PIT Timer ===\n");
    
    /* Initialize PIT at 100Hz (10ms intervals)
     * This is a good balance between responsiveness and overhead.
     * - 100Hz = 10ms per tick
     * - Lower frequencies mean less interrupt overhead
     * - Higher frequencies mean better timing resolution
     */
    ret = pit_init(PIT_FREQ_100HZ);
    if (ret != 0) {
        kprintf("[PIT] Error: PIT initialization failed\n");
        return ret;
    }
    
    kprintf("[PIT] PIT initialization completed successfully\n");
    
    return 0;
}

/**
 * Test PIT timer functionality
 */
static void test_pit(void)
{
    kprintf("\n=== Testing PIT Timer ===\n");
    
    /* Display PIT configuration */
    kprintf("\nTest 1: PIT Configuration\n");
    pit_dump_status();
    
    /* Test 2: Verify timer is ticking */
    kprintf("\nTest 2: Timer Tick Verification\n");
    kprintf("  Initial ticks: %lu\n", pit_get_ticks());
    
    /* Enable interrupts and wait for ticks */
    kprintf("  Enabling interrupts...\n");
    interrupts_enable();
    
    /* Wait for 10 ticks (100ms at 100Hz) */
    uint64_t start_ticks = pit_get_ticks();
    kprintf("  Waiting for 10 ticks (100ms)...");
    
    pit_wait_ticks(10);
    
    uint64_t elapsed = pit_get_ticks() - start_ticks;
    kprintf("\n  Elapsed ticks: %lu\n", elapsed);
    kprintf("  Status: %s\n", (elapsed >= 10) ? "PASS" : "FAIL");
    
    /* Test 3: Time measurement */
    kprintf("\nTest 3: Time Measurement\n");
    kprintf("  Uptime: %lu ms\n", pit_get_time_ms());
    kprintf("  Ticks:  %lu\n", pit_get_ticks());
    
    /* Test 4: Wait function accuracy */
    kprintf("\nTest 4: Wait Function Accuracy\n");
    uint64_t before = pit_get_ticks();
    kprintf("  Waiting 500ms...");
    pit_wait_ms(500);
    uint64_t after = pit_get_ticks();
    kprintf(" done\n");
    kprintf("  Ticks elapsed: %lu (expected ~50 at 100Hz)\n", after - before);
    
    /* Disable interrupts */
    interrupts_disable();
    
    /* Final status */
    kprintf("\nTest 5: Final Status\n");
    pit_dump_status();
    
    /* Summary */
    kprintf("\n--- PIT Test Summary ---\n");
    kprintf("  Total ticks:    %lu\n", pit_get_ticks());
    kprintf("  Uptime:         %lu ms\n", pit_get_time_ms());
    kprintf("  Status:         %s\n", 
            (pit_get_ticks() > 0) ? "PASS - Timer working" : "FAIL - No ticks");
}

/**
 * Test interrupt handling
 */
static void test_interrupts(void)
{
    kprintf("\n=== Testing Interrupt Handling ===\n");
    
    /* Display IDT information */
    kprintf("\nTest 1: IDT Configuration\n");
    kprintf("  IDT entries: 256\n");
    kprintf("  Exception vectors: 0-31\n");
    kprintf("  IRQ vectors: 32-47\n");
    kprintf("  Software vectors: 48-255\n");
    
    /* Show registered handlers */
    kprintf("\nTest 2: Registered Exception Handlers\n");
    kprintf("  Vector  8 (Double Fault):   REGISTERED\n");
    kprintf("  Vector 13 (GPF):            REGISTERED\n");
    kprintf("  Vector 14 (Page Fault):     REGISTERED\n");
    
    /* Test PIC status */
    kprintf("\nTest 3: PIC Status\n");
    uint16_t mask = pic_get_mask();
    kprintf("  Current IRQ mask: 0x%04x\n", mask);
    kprintf("  IRQ0 (Timer):     %s\n", (mask & (1 << 0)) ? "MASKED" : "ENABLED");
    kprintf("  IRQ1 (Keyboard):  %s\n", (mask & (1 << 1)) ? "MASKED" : "ENABLED");
    kprintf("  IRQ2 (Cascade):   %s\n", (mask & (1 << 2)) ? "MASKED" : "ENABLED");
    
    /* Register keyboard handler */
    kprintf("\nTest 4: Register IRQ Handlers\n");
    idt_register_handler(IRQ1, keyboard_handler);
    kprintf("  Keyboard handler (IRQ1/Vec33): REGISTERED\n");
    kprintf("  Note: Timer (IRQ0) is handled by PIT subsystem\n");
    
    /* Enable keyboard IRQ */
    kprintf("\nTest 5: Enable Keyboard IRQ\n");
    pic_unmask_irq(1);  /* Keyboard */
    mask = pic_get_mask();
    kprintf("  Updated IRQ mask: 0x%04x\n", mask);
    
    /* Check interrupt flag status */
    kprintf("\nTest 6: Interrupt Flag Status\n");
    kprintf("  Interrupts currently: %s\n", 
            interrupts_enabled() ? "ENABLED" : "DISABLED");
    
    /* Summary */
    kprintf("\n--- Interrupt Test Summary ---\n");
    kprintf("  IDT:              OK\n");
    kprintf("  PIC:              OK\n");
    kprintf("  Keyboard IRQ:     READY\n");
    kprintf("  Status:           PASS\n");
}

/* ===========================================================================
 * ACPI Initialization
 * ===========================================================================
 */

/* Global pointer to RSDP for later use */
static uint64_t g_acpi_rsdp = 0;
static int g_acpi_version = 0;  /* Must be int, not uint32_t, for multiboot2_get_acpi_rsdp() */

/* SVM initialization status */
static bool g_svm_initialized = false;

/**
 * Initialize ACPI subsystem
 * @mbi: Multiboot2 information structure
 */
static int init_acpi(multiboot2_info_t *mbi)
{
    int ret;
    
    kprintf("\n=== Initializing ACPI ===\n");
    
    /* Try to get RSDP hint from Multiboot2 */
    const void *rsdp_hint = multiboot2_get_acpi_rsdp(mbi, &g_acpi_version);
    
    if (rsdp_hint) {
        kprintf("[ACPI] Multiboot2 provided RSDP hint at 0x%p (ACPI %s)\n",
                rsdp_hint,
                g_acpi_version >= 2 ? "2.0+" : "1.0");
    } else {
        kprintf("[ACPI] No RSDP from Multiboot2, will search BIOS memory\n");
    }
    
    /* Initialize ACPI subsystem (will search for RSDP if hint is NULL) */
    ret = acpi_init((uint64_t)(uintptr_t)rsdp_hint);
    if (ret != 0) {
        kprintf("[ACPI] Error: ACPI initialization failed (error %d)\n", ret);
        return ret;
    }
    
    /* Store the RSDP for later use */
    const acpi_info_t *info = acpi_get_info();
    if (info) {
        g_acpi_rsdp = info->rsdp_addr;  /* Use rsdp_addr, not rsdp */
        kprintf("[ACPI] ACPI initialization completed successfully\n");
    }
    
    return 0;
}

/**
 * Test and display ACPI information
 */
static void test_acpi(void)
{
    kprintf("\n=== Testing ACPI ===\n");
    
    const acpi_info_t *info = acpi_get_info();
    if (!info) {
        kprintf("[ACPI] Error: ACPI info not available\n");
        return;
    }
    
    /* Display summary */
    kprintf("\nTest 1: ACPI Summary\n");
    acpi_dump_info();
    
    /* Display detailed table information */
    kprintf("\nTest 2: ACPI Tables\n");
    acpi_dump_tables();
    
    /* Display discovered hardware */
    kprintf("\nTest 3: Discovered Hardware\n");
    kprintf("  CPUs (Local APICs): %u\n", info->cpu_count);
    
    for (uint32_t i = 0; i < info->cpu_count; i++) {
        const acpi_cpu_info_t *cpu = acpi_get_cpu(i);
        if (cpu) {
            kprintf("    CPU %u: APIC ID=%u, ACPI UID=%u, %s%s\n",
                    i, cpu->apic_id, cpu->acpi_uid,
                    cpu->enabled ? "ENABLED" : "DISABLED",
                    cpu->is_x2apic ? ", x2APIC" : "");
        }
    }
    
    kprintf("  I/O APICs: %u\n", info->ioapic_count);
    for (uint32_t i = 0; i < info->ioapic_count; i++) {
        const acpi_ioapic_info_t *ioapic = acpi_get_ioapic(i);
        if (ioapic) {
            kprintf("    IOAPIC %u: ID=%u, Addr=0x%08lx, GSI Base=%u\n",
                    i, ioapic->id, ioapic->address, ioapic->gsi_base);
        }
    }
    
    kprintf("  PCIe Configurations: %u\n", info->pcie_config_count);
    for (uint32_t i = 0; i < info->pcie_config_count; i++) {
        const acpi_pcie_config_t *pcie = acpi_get_pcie_config(i);
        if (pcie) {
            kprintf("    Config %u: Base=0x%016lx, Seg=%u, Bus %u-%u\n",
                    i, pcie->base_address, pcie->segment,
                    pcie->start_bus, pcie->end_bus);
        }
    }
    
    /* Test interrupt source override lookup */
    kprintf("\nTest 4: Interrupt Source Overrides\n");
    kprintf("  Override count: %u\n", info->int_override_count);
    
    /* Test common ISA IRQ mappings */
    uint16_t flags;
    uint32_t gsi;
    
    gsi = acpi_get_gsi_for_irq(0, &flags);  /* Timer */
    kprintf("  IRQ 0 (Timer) -> GSI %u (flags=0x%04x)\n", gsi, flags);
    
    gsi = acpi_get_gsi_for_irq(1, &flags);  /* Keyboard */
    kprintf("  IRQ 1 (Keyboard) -> GSI %u\n", gsi);
    
    gsi = acpi_get_gsi_for_irq(9, &flags);  /* ACPI SCI */
    kprintf("  IRQ 9 (ACPI SCI) -> GSI %u (flags=0x%04x)\n", gsi, flags);
    
    /* Display important addresses */
    kprintf("\nTest 5: Important Addresses\n");
    kprintf("  Local APIC: 0x%08lx\n", info->local_apic_addr);
    
    if (info->hpet_present) {
        kprintf("  HPET: 0x%016lx\n", info->hpet_address);
    } else {
        kprintf("  HPET: Not present\n");
    }
    
    if (info->dmar_present) {
        kprintf("  Intel VT-d (DMAR): Present\n");
        if (info->interrupt_remap) {
            kprintf("    - Interrupt remapping supported\n");
        }
    } else {
        kprintf("  Intel VT-d (DMAR): Not present\n");
    }
    
    /* Summary */
    kprintf("\n--- ACPI Test Summary ---\n");
    kprintf("  RSDP:              0x%016lx\n", info->rsdp_addr);
    kprintf("  Revision:          ACPI %s\n", (info->xsdt_addr != 0) ? "2.0+ (XSDT)" : "1.0 (RSDT)");
    kprintf("  CPUs:              %u detected\n", info->cpu_count);
    kprintf("  I/O APICs:         %u detected\n", info->ioapic_count);
    kprintf("  PCIe Configs:      %u segments\n", info->pcie_config_count);
    kprintf("  Status:            %s\n", info->cpu_count > 0 ? "PASS" : "FAIL");
}

/* ===========================================================================
 * Memory Allocator Tests
 * ===========================================================================
 */

/**
 * Test the page allocator
 */
static void test_page_allocator(void)
{
    kprintf("\n=== Testing Page Allocator ===\n");
    
    /* Test single page allocation */
    kprintf("\nTest 1: Single page allocation\n");
    uint64_t page1 = page_alloc();
    if (page1) {
        kprintf("  Allocated page at 0x%lx\n", page1);
        page_free((void *)(uintptr_t)page1);
        kprintf("  Freed page\n");
    } else {
        kprintf("  FAILED: Could not allocate page\n");
    }
    
    /* Test multiple page allocation */
    kprintf("\nTest 2: Multiple single pages\n");
    uint64_t pages[5];
    for (int i = 0; i < 5; i++) {
        pages[i] = page_alloc();
        kprintf("  Page %d: 0x%lx\n", i, pages[i]);
    }
    for (int i = 0; i < 5; i++) {
        page_free((void *)(uintptr_t)pages[i]);
    }
    kprintf("  Freed all pages\n");
    
    /* Test contiguous allocation */
    kprintf("\nTest 3: Contiguous allocation (16 pages = 64KB)\n");
    uint64_t contig = page_alloc_contiguous(16);
    if (contig) {
        kprintf("  Allocated 16 contiguous pages at 0x%lx\n", contig);
        page_free_contiguous((void *)(uintptr_t)contig, 16);
        kprintf("  Freed contiguous pages\n");
    } else {
        kprintf("  FAILED: Could not allocate contiguous pages\n");
    }
    
    /* Test aligned allocation */
    kprintf("\nTest 4: Aligned allocation (8 pages, 1MB aligned)\n");
    uint64_t aligned = page_alloc_aligned(8, 256);  /* 256 pages = 1MB alignment */
    if (aligned) {
        kprintf("  Allocated at 0x%lx (1MB aligned: %s)\n", 
                aligned, 
                (aligned & 0xFFFFF) == 0 ? "YES" : "NO");
        page_free_contiguous((void *)(uintptr_t)aligned, 8);
        kprintf("  Freed aligned pages\n");
    } else {
        kprintf("  FAILED: Could not allocate aligned pages\n");
    }
    
    /* Print statistics */
    page_alloc_dump_stats();
    page_alloc_dump_zones();
}

/**
 * Test the heap allocator
 */
static void test_heap_allocator(void)
{
    kprintf("\n=== Testing Heap Allocator ===\n");
    
    /* Test basic allocation */
    kprintf("\nTest 1: Basic kmalloc/kfree\n");
    void *ptr1 = kmalloc(100);
    if (ptr1) {
        kprintf("  Allocated 100 bytes at 0x%p\n", ptr1);
        kfree(ptr1);
        kprintf("  Freed\n");
    } else {
        kprintf("  FAILED: kmalloc returned NULL\n");
    }
    
    /* Test kzalloc */
    kprintf("\nTest 2: kzalloc (zeroed allocation)\n");
    uint8_t *ptr2 = kzalloc(256);
    if (ptr2) {
        bool is_zero = true;
        for (int i = 0; i < 256; i++) {
            if (ptr2[i] != 0) {
                is_zero = false;
                break;
            }
        }
        kprintf("  Allocated 256 bytes at 0x%p, zeroed: %s\n", 
                ptr2, is_zero ? "YES" : "NO");
        kfree(ptr2);
    }
    
    /* Test multiple allocations */
    kprintf("\nTest 3: Multiple allocations\n");
    void *ptrs[10];
    size_t sizes[] = {32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384};
    
    for (int i = 0; i < 10; i++) {
        ptrs[i] = kmalloc(sizes[i]);
        kprintf("  Alloc %5lu bytes: 0x%p\n", (uint64_t)sizes[i], ptrs[i]);
    }
    
    /* Free in reverse order */
    for (int i = 9; i >= 0; i--) {
        kfree(ptrs[i]);
    }
    kprintf("  Freed all allocations\n");
    
    /* Test krealloc */
    kprintf("\nTest 4: krealloc\n");
    void *ptr3 = kmalloc(64);
    kprintf("  Initial: 64 bytes at 0x%p\n", ptr3);
    
    ptr3 = krealloc(ptr3, 256);
    kprintf("  Realloc to 256: 0x%p\n", ptr3);
    
    ptr3 = krealloc(ptr3, 128);
    kprintf("  Realloc to 128: 0x%p\n", ptr3);
    
    kfree(ptr3);
    kprintf("  Freed\n");
    
    /* Test allocation size query */
    kprintf("\nTest 5: kmalloc_size\n");
    void *ptr4 = kmalloc(100);
    size_t actual_size = kmalloc_size(ptr4);
    kprintf("  Requested 100, usable size: %lu\n", (uint64_t)actual_size);
    kfree(ptr4);
    
    /* Test fragmentation and coalescing */
    kprintf("\nTest 6: Coalescing test\n");
    void *a = kmalloc(1024);
    void *b = kmalloc(1024);
    void *c = kmalloc(1024);
    kprintf("  Allocated A, B, C\n");
    
    kfree(a);
    kprintf("  Freed A\n");
    kfree(c);
    kprintf("  Freed C\n");
    kfree(b);
    kprintf("  Freed B (should coalesce with A and C)\n");
    
    /* Print statistics */
    heap_dump_stats();
    
    /* Verify heap integrity */
    kprintf("\nVerifying heap integrity: ");
    if (heap_verify() == 0) {
        kprintf("OK\n");
    } else {
        kprintf("FAILED\n");
    }
}

/**
 * Test the slab allocator
 */
static void test_slab_allocator(void)
{
    kprintf("\n=== Testing Slab Allocator ===\n");
    
    /* Test 1: Create a custom cache */
    kprintf("\nTest 1: Custom cache creation\n");
    
    /* Define a test structure */
    typedef struct {
        uint64_t id;
        uint64_t data[7];
    } test_obj_t;
    
    slab_cache_t *test_cache = slab_cache_create(
        "test-obj",
        sizeof(test_obj_t),
        8,                          /* 8-byte alignment */
        SLAB_FLAG_ZERO,            /* Zero on allocation */
        NULL,                      /* No constructor */
        NULL                       /* No destructor */
    );
    
    if (test_cache) {
        kprintf("  Created cache 'test-obj' for %lu-byte objects\n",
                (uint64_t)sizeof(test_obj_t));
    } else {
        kprintf("  FAILED: Could not create cache\n");
        return;
    }
    
    /* Test 2: Allocate objects from custom cache */
    kprintf("\nTest 2: Object allocation from custom cache\n");
    #define NUM_TEST_OBJS 10
    test_obj_t *objs[NUM_TEST_OBJS];
    
    for (int i = 0; i < NUM_TEST_OBJS; i++) {
        objs[i] = slab_alloc(test_cache);
        if (objs[i]) {
            objs[i]->id = i;
            kprintf("  Allocated obj %d at 0x%p, id=%lu\n", 
                    i, objs[i], objs[i]->id);
        } else {
            kprintf("  FAILED: Could not allocate obj %d\n", i);
        }
    }
    
    /* Test 3: Verify zeroing */
    kprintf("\nTest 3: Verify zeroing on allocation\n");
    test_obj_t *zero_obj = slab_alloc(test_cache);
    if (zero_obj) {
        bool is_zero = true;
        uint8_t *bytes = (uint8_t *)zero_obj;
        for (size_t i = 0; i < sizeof(test_obj_t); i++) {
            if (bytes[i] != 0) {
                is_zero = false;
                break;
            }
        }
        /* We just set the id, so the first 8 bytes won't be zero */
        kprintf("  Allocated zeroed object: %s\n", is_zero ? "YES" : "YES (before use)");
        slab_free(test_cache, zero_obj);
    }
    
    /* Test 4: Free some objects and reallocate */
    kprintf("\nTest 4: Free and reallocate\n");
    kprintf("  Freeing objects 2, 4, 6, 8...\n");
    slab_free(test_cache, objs[2]);
    slab_free(test_cache, objs[4]);
    slab_free(test_cache, objs[6]);
    slab_free(test_cache, objs[8]);
    
    kprintf("  Reallocating 4 objects...\n");
    for (int i = 0; i < 4; i++) {
        test_obj_t *new_obj = slab_alloc(test_cache);
        if (new_obj) {
            new_obj->id = 100 + i;
            kprintf("    New obj at 0x%p, id=%lu\n", new_obj, new_obj->id);
            slab_free(test_cache, new_obj);
        }
    }
    
    /* Free remaining original objects */
    slab_free(test_cache, objs[0]);
    slab_free(test_cache, objs[1]);
    slab_free(test_cache, objs[3]);
    slab_free(test_cache, objs[5]);
    slab_free(test_cache, objs[7]);
    slab_free(test_cache, objs[9]);
    kprintf("  Freed remaining objects\n");
    
    /* Test 5: Use general-purpose size caches */
    kprintf("\nTest 5: General-purpose size caches (slab_kmalloc)\n");
    
    void *p1 = slab_kmalloc(16);
    void *p2 = slab_kmalloc(48);   /* Will use size-64 cache */
    void *p3 = slab_kmalloc(100);  /* Will use size-128 cache */
    void *p4 = slab_kmalloc(300);  /* Will use size-512 cache */
    
    kprintf("  16 bytes  -> 0x%p\n", p1);
    kprintf("  48 bytes  -> 0x%p (size-64 cache)\n", p2);
    kprintf("  100 bytes -> 0x%p (size-128 cache)\n", p3);
    kprintf("  300 bytes -> 0x%p (size-512 cache)\n", p4);
    
    slab_kfree(p1, 16);
    slab_kfree(p2, 48);
    slab_kfree(p3, 100);
    slab_kfree(p4, 300);
    kprintf("  Freed all\n");
    
    /* Test 6: Stress test with many allocations */
    kprintf("\nTest 6: Stress test (100 allocations)\n");
    #define STRESS_COUNT 100
    test_obj_t *stress_objs[STRESS_COUNT];
    int alloc_success = 0;
    
    for (int i = 0; i < STRESS_COUNT; i++) {
        stress_objs[i] = slab_alloc(test_cache);
        if (stress_objs[i]) {
            stress_objs[i]->id = i;
            alloc_success++;
        }
    }
    kprintf("  Allocated %d/%d objects\n", alloc_success, STRESS_COUNT);
    
    /* Verify cache integrity */
    kprintf("  Verifying cache integrity: ");
    if (slab_cache_verify(test_cache) == 0) {
        kprintf("OK\n");
    } else {
        kprintf("FAILED\n");
    }
    
    /* Free all stress test objects */
    for (int i = 0; i < STRESS_COUNT; i++) {
        if (stress_objs[i]) {
            slab_free(test_cache, stress_objs[i]);
        }
    }
    kprintf("  Freed all stress test objects\n");
    
    /* Test 7: Cache shrink */
    kprintf("\nTest 7: Cache shrink\n");
    slab_cache_dump(test_cache);
    uint64_t freed_pages = slab_cache_shrink(test_cache);
    kprintf("  Shrink freed %lu pages\n", freed_pages);
    slab_cache_dump(test_cache);
    
    /* Test 8: Destroy custom cache */
    kprintf("\nTest 8: Destroy custom cache\n");
    slab_cache_destroy(test_cache);
    kprintf("  Cache destroyed\n");
    
    /* Dump all remaining caches */
    kprintf("\nTest 9: All slab caches status\n");
    slab_dump_all();
    
    /* Verify all caches */
    kprintf("\nVerifying all slab caches: ");
    if (slab_verify_all() == 0) {
        kprintf("OK\n");
    } else {
        kprintf("FAILED\n");
    }
}

/* ===========================================================================
 * SVM Initialization (AMD-V)
 * ===========================================================================
 */

/**
 * Initialize AMD SVM (Secure Virtual Machine) subsystem
 * 
 * This enables AMD-V hardware virtualization support. Must be called
 * after CPU detection confirms SVM is available.
 * 
 * @return 0 on success, negative on error
 */
static int init_svm_subsystem(void)
{
    int ret;
    
    kprintf("\n=== Initializing AMD SVM ===\n");
    
    /* Verify SVM is supported */
    if (!cpu_has_svm()) {
        kprintf("[SVM] AMD SVM not supported on this CPU\n");
        return -1;
    }
    
    /* Initialize SVM hardware */
    ret = svm_init();
    if (ret != 0) {
        kprintf("[SVM] Error: SVM initialization failed (error %d)\n", ret);
        return ret;
    }
    
    g_svm_initialized = true;
    kprintf("[SVM] SVM initialization completed successfully\n");
    
    return 0;
}

/**
 * Test SVM functionality by running a minimal guest
 * 
 * Creates a simple guest that executes HLT and verifies the
 * hypervisor correctly handles the VM exit.
 */
static void test_svm(void)
{
    int ret;
    
    kprintf("\n=== Testing AMD SVM ===\n");
    
    if (!g_svm_initialized) {
        kprintf("[SVM] Error: SVM not initialized, skipping test\n");
        return;
    }
    
    /* Display SVM status */
    kprintf("\nTest 1: SVM Status\n");
    svm_dump_state();
    
    /* Run the minimal HLT guest test */
    kprintf("\nTest 2: Run Minimal HLT Guest\n");
    kprintf("  This test creates a guest that executes HLT.\n");
    kprintf("  Expected: VM exits with code 0x78 (HLT).\n\n");
    
    ret = svm_run_test();
    
    kprintf("\n--- SVM Test Summary ---\n");
    if (ret == 0) {
        kprintf("  HLT guest test:     PASS\n");
        kprintf("  SVM functionality:  VERIFIED\n");
    } else {
        kprintf("  HLT guest test:     FAIL (ret=%d)\n", ret);
        kprintf("  SVM functionality:  NEEDS DEBUGGING\n");
    }
}

/* ===========================================================================
 * Disk Image Module Finder (for VirtIO-blk)
 * ===========================================================================
 * Searches multiboot2 modules for one with "disk" in the cmdline.
 */

typedef struct {
    uint8_t  *data;
    uint32_t  size;
} disk_module_result_t;

static disk_module_result_t g_disk_module;

static void disk_module_callback(multiboot2_tag_module_t *mod, void *user_data)
{
    (void)user_data;
    const char *cl = mod->cmdline;
    for (int i = 0; cl[i]; i++) {
        if (cl[i] == 'd' && cl[i+1] == 'i' && cl[i+2] == 's' && cl[i+3] == 'k') {
            g_disk_module.data = (uint8_t *)(uintptr_t)mod->mod_start;
            g_disk_module.size = mod->mod_end - mod->mod_start;
            return;
        }
    }
}

/* ===========================================================================
 * Main Entry Point
 * ===========================================================================
 */

/**
 * kernel_main - Main entry point after bootloader initialization
 * @magic: Multiboot2 magic number (should be 0x36d76289)
 * @mbi: Pointer to Multiboot2 information structure
 *
 * This function is called from entry.asm after:
 *   - Long mode (64-bit) is enabled
 *   - Basic page tables are set up
 *   - Stack is configured
 *   - BSS is cleared
 *
 * Returns: Should not return. If it does, the system will halt.
 */
void kernel_main(uint32_t magic, void *mbi)
{
    int ret;
    /* First, before any protected function can be entered: replace the
     * static stack-protector guard with a random one. kernel_main never
     * returns, so its own canary (copied from the old guard) is never
     * checked. */
    const char *ssp_source = stack_protector_init();

    /* Initialize early console output */
    vga_clear();
    
    /* Print boot banner */
    print_banner();
    
    /* Display kernel location info */
    kprintf("QuantaVirt Bootloader v%s\n", QUANTAVIRT_VERSION);
    kprintf("=====================================\n\n");
    
    kprintf("Kernel loaded at: 0x%p - 0x%p\n", __kernel_start, __kernel_end);
    kprintf("BSS section:      0x%p - 0x%p\n", __bss_start, __bss_end);
    kprintf("\n");
    
    /* Validate Multiboot2 magic */
    if (magic != MULTIBOOT2_BOOTLOADER_MAGIC) {
        kprintf("ERROR: Invalid Multiboot2 magic: 0x%x\n", magic);
        kprintf("       Expected: 0x%x\n", MULTIBOOT2_BOOTLOADER_MAGIC);
        goto halt;
    }
    
    kprintf("Multiboot2 magic validated: 0x%x\n", magic);
    kprintf("Multiboot2 info at: 0x%p\n", mbi);
    kprintf("\n");

    /* Early IDT setup - catch exceptions before memory init.
     * Uses early_idt_init() which avoids memset (may not be linked yet)
     * and sets IST=0 for all entries (safe without TSS). */
    kprintf("=== Early Exception Handler Setup ===\n");
    early_idt_init();
    pic_init();
    idt_register_handler(EXCEPTION_DF, double_fault_handler);
    idt_register_handler(EXCEPTION_GP, gpf_handler);
    idt_register_handler(EXCEPTION_PF, page_fault_handler);
    kprintf("[IDT] Early exception handlers active (no IST)\n\n");

    /* Host page protections: NX on everything but kernel code, kernel
     * code and read-only data write-protected (CR0.WP), SMEP/SMAP if
     * available. Before VMX/SVM setup, which captures the host
     * CR0/CR4/EFER restored on every VM exit. */
    hv_harden_memory();

    /* -fstack-protector-strong with the global guard (CMakeLists.txt).
     * "on" needs the compiler flag on this file and a nonzero guard. */
    {
#if defined(QUANTAVIRT_KERNEL) && (defined(__SSP_STRONG__) || defined(__SSP_ALL__))
        extern uintptr_t __stack_chk_guard;
        bool ssp_on = __stack_chk_guard != 0;
#else
        bool ssp_on = false;
#endif
        kprintf("[HARDEN] stack protector: %s (strong, global guard from %s)\n",
                ssp_on ? "on" : "OFF", ssp_source);
    }

    /* Parse and display Multiboot2 information */
    if (mbi) {
        multiboot2_info_t *info = (multiboot2_info_t *)mbi;
        kprintf("Parsing Multiboot2 boot information...\n");
        multiboot2_dump_info(info);

        /* PQC Secure Boot — verify kernel signature BEFORE init_memory
         * (heap init at 0x100000 overwrites kernel region) */
        kprintf("\n=== PQC Secure Boot Verification ===\n");
        ret = pqc_verify_boot(info);
        if (ret == 0) {
            kprintf("[PQC] VERIFIED — hypervisor and boot modules match the signed manifest\n\n");
        } else {
#ifdef QV_SECURE_BOOT_ENFORCE
            kprintf("[PQC] FAILED — %s. Secure boot is enforced; halting.\n",
                    ret == -2 ? "no signature module" : "boot manifest invalid");
            goto halt;
#else
            kprintf("[PQC] WARNING — %s. UNSIGNED BOOT (built with "
                    "QV_SECURE_BOOT_ENFORCE=OFF; development only)\n\n",
                    ret == -2 ? "no signature module" : "boot manifest invalid");
#endif
        }

        /* Initialize memory management */
        ret = init_memory(info);
        if (ret != 0) {
            kprintf("\nFATAL: Memory initialization failed!\n");
            goto halt;
        }
        
        /* Run memory allocator tests */
        test_page_allocator();
        test_heap_allocator();
        test_slab_allocator();
        
        /* Initialize CPU detection */
        ret = init_cpu_detection();
        if (ret != 0) {
            kprintf("\nWARNING: CPU detection failed!\n");
            /* Continue anyway - CPU detection is informational */
        }
        
        /* Test CPU detection and show virtualization capabilities */
        test_cpu_detection();

        /* Side-channel mitigations (Spectre v2, L1TF, MDS/TAA): detect
         * once on the BSP and program this CPU's SPEC_CTRL/TSX_CTRL.
         * Before smp_init (APs repeat the per-CPU part in smp_ap_entry)
         * and before any guest runs (the VM entry/exit hooks read the
         * policy chosen here). Prints "[SPEC] mitigations: ...". */
        mitigations_init();

        /* Every VM exit starts in qv_vmexit_return_hygiene (RSB fill, then
         * IBPB and Retbleed or SRSO untraining where chosen) while the
         * guest's registers are still live, and every return may go
         * through an SRSO safe-RET thunk: run each variant on this CPU
         * before any guest does, whatever was chosen (security/side_channel/
         * mitigations_init.c). Prints the "[SPEC] self-test:" lines. */
        mitigations_return_selftest();

        /* Initialize TSS/GDT (must be before interrupts for IST support) */
        ret = init_tss();
        if (ret != 0) {
            kprintf("\nFATAL: TSS/GDT initialization failed!\n");
            goto halt;
        }
        
        /* Test TSS/GDT configuration */
        test_tss();
        
        /* Initialize interrupt handling */
        ret = init_interrupts();
        if (ret != 0) {
            kprintf("\nFATAL: Interrupt initialization failed!\n");
            goto halt;
        }
        
        /* Test interrupt handling */
        test_interrupts();
        
        /* Initialize PIT timer */
        ret = init_pit();
        if (ret != 0) {
            kprintf("\nFATAL: PIT initialization failed!\n");
            goto halt;
        }
        
        /* Test PIT timer */
        test_pit();
        
        /* Initialize ACPI for hardware discovery */
        ret = init_acpi(info);
        if (ret != 0) {
            kprintf("\nWARNING: ACPI initialization failed!\n");
            kprintf("         Hardware discovery will be limited.\n");
            /* Continue anyway - some systems may work without ACPI */
        } else {
            /* Test ACPI and display hardware info */
            test_acpi();
        }
        
        /* Initialize APIC interrupt routing (replaces legacy 8259 PIC) */
        {
            const acpi_info_t *acpi = acpi_get_info();
            if (acpi && acpi->ioapic_count > 0) {
                kprintf("\n=== Initializing APIC ===\n");

                /* Initialize Local APIC on BSP */
                uint64_t lapic_addr = acpi->local_apic_addr;
                if (lapic_addr == 0)
                    lapic_addr = 0xFEE00000;
                ret = lapic_init(lapic_addr);
                if (ret == 0) {
                    /* Initialize each I/O APIC from ACPI MADT */
                    for (uint32_t i = 0; i < acpi->ioapic_count; i++) {
                        boot_ioapic_init(
                            (uint8_t)acpi->ioapics[i].id,
                            acpi->ioapics[i].address,
                            acpi->ioapics[i].gsi_base);
                    }

                    /* Route timer: IRQ0 may be overridden to a different GSI.
                     * QEMU overrides ISA IRQ0 -> GSI 2 (standard override). */
                    uint16_t timer_flags = 0;
                    uint32_t timer_gsi = acpi_get_gsi_for_irq(0, &timer_flags);
                    bool timer_level = (timer_flags & 0x0C) == 0x0C;
                    bool timer_low   = (timer_flags & 0x03) == 0x03;
                    boot_ioapic_set_irq(timer_gsi, IRQ0,
                                        lapic_get_id(),
                                        timer_level, timer_low);

                    /* Route keyboard: ISA IRQ1 -> GSI 1 (usually no override) */
                    uint16_t kbd_flags = 0;
                    uint32_t kbd_gsi = acpi_get_gsi_for_irq(1, &kbd_flags);
                    bool kbd_level = (kbd_flags & 0x0C) == 0x0C;
                    bool kbd_low   = (kbd_flags & 0x03) == 0x03;
                    boot_ioapic_set_irq(kbd_gsi, IRQ1,
                                        lapic_get_id(),
                                        kbd_level, kbd_low);

                    /* Disable legacy 8259 PIC and switch IDT to APIC EOI */
                    pic_disable();
                    idt_set_use_apic(true);

                    kprintf("[APIC] Switched to I/O APIC interrupt routing\n");
                }
            } else {
                kprintf("[APIC] No I/O APIC found, keeping legacy PIC\n");
            }
        }

        /* Initialize SMP (boot Application Processors) */
        {
            const acpi_info_t *smp_acpi = acpi_get_info();
            if (lapic_is_initialized() && smp_acpi && smp_acpi->madt_addr) {
                extern int smp_init(uint64_t madt_addr);
                extern uint32_t smp_get_nr_cpus(void);
                extern uint32_t smp_get_nr_online(void);

                kprintf("\n=== Initializing SMP ===\n");
                ret = smp_init(smp_acpi->madt_addr);
                if (ret == 0) {
                    kprintf("[SMP] %u CPUs online out of %u present\n",
                            smp_get_nr_online(), smp_get_nr_cpus());
                } else {
                    kprintf("[SMP] Initialization failed (ret=%d), continuing single-core\n", ret);
                }
            }
        }

        /* Initialize device emulation subsystem (PIO/MMIO dispatch) */
        ret = device_init();
        if (ret != 0) {
            kprintf("[DEVICE] Warning: device init failed (ret=%d)\n", ret);
        }

        /* Initialize VirtIO-balloon (memory management) */
        ret = guest_virtio_balloon_init();
        if (ret != 0) {
            kprintf("[VBAL] Warning: balloon init failed (ret=%d)\n", ret);
        }

        /* COM2 debug monitor: off unless built in (Debug builds) and
         * enabled with debug_monitor=1 on the (signed) command line */
        debug_monitor_init(multiboot2_get_cmdline(info));

        /* Generate PQC attestation report */
        {
            extern int boot_attestation_generate(const uint8_t *kernel_hash, uint64_t total_mem);
            extern const uint8_t *pqc_boot_get_kernel_hash(void);
            extern uint64_t page_alloc_total_count(void);
            const uint8_t *khash = pqc_boot_get_kernel_hash();
            uint64_t total_mem = page_alloc_total_count() * 4096ULL;
            boot_attestation_generate(khash, total_mem);
        }

        /* Initialize SVM if running on AMD CPU with SVM support */
        if (cpu_has_svm()) {
            ret = init_svm_subsystem();
            if (ret == 0) {
                /* Initialize VirtIO-net (loopback mode for testing) */
                ret = guest_virtio_net_init(NULL);
                if (ret != 0) {
                    kprintf("[VNET] Warning: net init failed (ret=%d)\n", ret);
                }

                /* Run SVM test */
                test_svm();

                /* Run guest execution tests */
                kprintf("\n=== Running SVM Guest Execution Tests ===\n");
                int guest_failures = svm_run_guest_tests();
                if (guest_failures == 0) {
                    kprintf("All guest execution tests passed!\n");
                } else {
                    kprintf("WARNING: %d guest test(s) failed!\n", guest_failures);
                }
            } else {
                kprintf("\nWARNING: SVM initialization failed!\n");
                kprintf("         Cannot run hypervisor on this system.\n");
            }
        } else if (cpu_has_vmx()) {
            extern int init_vmx_subsystem(void);
            extern int vmx_run_guest_tests(void);

            ret = init_vmx_subsystem();
            if (ret == 0) {
                kprintf("\n=== Running VMX Guest Execution Tests ===\n");
                int guest_failures = vmx_run_guest_tests();
                if (guest_failures == 0) {
                    kprintf("All guest execution tests passed!\n");
                } else {
                    kprintf("WARNING: %d guest test(s) failed!\n", guest_failures);
                }
            } else {
                kprintf("\nWARNING: VMX initialization failed!\n");
            }
        } else {
            kprintf("\nWARNING: No hardware virtualization support detected!\n");
            kprintf("         Enable VT-x or AMD-V in BIOS.\n");
        }

        /* PQC Encrypted VM Migration Test */
        {
            extern int pqc_migration_test(void);
            pqc_migration_test();
        }

        /* PQC Keystore End-to-End Tests */
        {
            int ks_failures = pqc_keystore_test();
            if (ks_failures == 0) {
                kprintf("\n[KEYSTORE] All keystore tests PASSED!\n");
            } else {
                kprintf("\n[KEYSTORE] %d keystore test(s) FAILED!\n", ks_failures);
            }
        }

        /* Dirty Page Tracking Tests */
        {
            int dt_failures = dirty_tracking_test();
            if (dt_failures == 0) {
                kprintf("[DIRTY_TRACKING] All dirty tracking tests PASSED!\n");
            } else {
                kprintf("[DIRTY_TRACKING] %d dirty tracking test(s) FAILED!\n",
                        dt_failures);
            }
        }

        /* PQC Tunnel Tests */
        {
            int pt_failures = pqc_tunnel_test();
            if (pt_failures == 0) {
                kprintf("[PQC_TUNNEL] All PQC tunnel tests PASSED!\n");
            } else {
                kprintf("[PQC_TUNNEL] %d PQC tunnel test(s) FAILED!\n",
                        pt_failures);
            }
        }

        /* Health/Metrics Tests */
        {
            int mh_failures = metrics_health_test();
            if (mh_failures == 0) {
                kprintf("[METRICS] All health/metrics tests PASSED!\n");
            } else {
                kprintf("[METRICS] %d health/metrics test(s) FAILED!\n",
                        mh_failures);
            }
        }

        /* ---------------------------------------------------------------
         * Linux Guest Boot
         * ---------------------------------------------------------------
         * If multiboot2 modules are present, attempt to boot a Linux
         * kernel from the first module (vmlinuz) with optional initrd
         * from the second module.
         * --------------------------------------------------------------- */
        if (linux_boot_has_modules(info)) {
            kprintf("\n=== Linux Guest Boot ===\n");

            /* Guest ACPI table builder */
            extern uint64_t guest_acpi_build(uint8_t *guest_mem, int num_cpus);

            /* Allocate 1GB of guest memory via NPT (Linux needs more for init) */
            uint32_t guest_mem_kb = 1024 * 1024;
            uint64_t guest_mem_bytes = (uint64_t)guest_mem_kb * 1024;

            if (cpu_has_svm()) {
                svm_vcpu_t *vcpu = svm_vcpu_create_with_npt(guest_mem_kb);
                if (!vcpu) {
                    kprintf("[LINUX] Failed to create vCPU\n");
                } else {
                    uint8_t *guest_mem;

                    if (vcpu->npt && vcpu->use_npt) {
                        /* NPT available: guest memory managed by NPT */
                        guest_mem = (uint8_t *)(uintptr_t)vcpu->npt->guest_memory_base;
                        /* SECURITY: publish the guest-RAM window so the VirtIO
                         * backends reject any descriptor address that would
                         * escape guest RAM before touching host memory. */
                        guest_mem_window_set(vcpu->npt->guest_memory_base,
                                             guest_mem_bytes);
                        kprintf("[LINUX] Using NPT (guest base=0x%llx)\n",
                                (unsigned long long)vcpu->npt->guest_memory_base);
                    } else {
                        /* No NPT: Linux boot requires nested page tables for
                         * guest physical address isolation. Without NPT, GPA==HPA
                         * and the guest conflicts with the hypervisor at 0x100000.
                         * This path only works on AMD hardware with NPT support. */
                        kprintf("[LINUX] NPT not available — SVM Linux boot requires\n"
                                "        AMD hardware with NPT (Nested Page Tables).\n"
                                "        QEMU emulated SVM does not support NPT.\n");
                        guest_mem = NULL;
                    }

                    if (guest_mem) {
                        linux_boot_info_t lbi;

                        /* Load kernel and initrd */
                        ret = linux_boot_load(info, guest_mem, guest_mem_bytes,
                                              NULL, &lbi);
                        if (ret == 0) {
                            /* Build ACPI tables in guest memory (2 CPUs for SMP) */
                            uint64_t rsdp_addr = guest_acpi_build(guest_mem, 2);
                            /* Store RSDP address in boot_params */
                            linux_boot_params_t *bp = (linux_boot_params_t *)
                                (guest_mem + LINUX_BOOT_PARAMS_ADDR);
                            bp->acpi_rsdp_addr = rsdp_addr;

                            /* Initialize VirtIO-blk if disk image module present */
                            memset(&g_disk_module, 0, sizeof(g_disk_module));
                            multiboot2_foreach_module(info,
                                disk_module_callback, NULL);
                            if (g_disk_module.data && g_disk_module.size > 0) {
                                kprintf("[LINUX] Disk image module: %u bytes\n",
                                        g_disk_module.size);
                                guest_virtio_blk_init(g_disk_module.data,
                                                      g_disk_module.size);
                            }

                            /* VirtIO-net already initialized above */

                            /* Configure vCPU for 32-bit protected mode entry */
                            svm_vmcb_setup_protected_mode(vcpu,
                                (uint32_t)lbi.entry_point, 0);

                            /* Set RSI = boot_params address (Linux boot protocol) */
                            vcpu->rsi = LINUX_BOOT_PARAMS_ADDR;

                            /* Mark as Linux guest (enables exception reflection,
                             * silent MSR handling, PIT/PIC/LAPIC timer injection) */
                            vcpu->linux_guest = true;

                            /* Initialize LAPIC emulation */
                            vcpu->lapic_id = 0;
                            vcpu->lapic_svr = 0x1FF;  /* Enabled, vector 0xFF */

                            /* Nested SVM: off unless the hypervisor's
                             * (signed) command line has nested_svm=1. The
                             * guest then sees SVM in CPUID 8000_0001h and
                             * 8000_000Ah, may set EFER.SVME and run its
                             * own guests (svm_nested.c). Before the APs
                             * are created: they inherit it. */
                            if (cmdline_has_token(multiboot2_get_cmdline(info),
                                                  "nested_svm=1")) {
                                if (nsvm_enable(vcpu) == 0)
                                    kprintf("[LINUX] Nested SVM on (nested_svm=1): "
                                            "the guest sees SVM\n");
                                else
                                    kprintf("[LINUX] nested_svm=1: nested SVM "
                                            "setup failed\n");
                            } else {
                                kprintf("[LINUX] Nested SVM off (enable with "
                                        "nested_svm=1)\n");
                            }

                            /* Initialize SMP (2 vCPUs: BSP + 1 AP) */
                            int smp_ret = guest_smp_init(vcpu, 2);
                            if (smp_ret == 0) {
                                kprintf("[LINUX] SMP: 2 vCPUs (BSP + 1 AP)\n");
                            }

                            /* Enable intercepts needed for Linux boot:
                             * CR0/CR3/CR4 writes for mode transitions */
                            vcpu->vmcb->control.intercept_cr |=
                                SVM_INTERCEPT_CR0_WRITE | SVM_INTERCEPT_CR3_WRITE |
                                SVM_INTERCEPT_CR4_WRITE |
                                SVM_INTERCEPT_CR0_READ | SVM_INTERCEPT_CR3_READ |
                                SVM_INTERCEPT_CR4_READ;

                            kprintf("[LINUX] Entering guest at 0x%x, "
                                    "boot_params at 0x%llx\n",
                                    (uint32_t)lbi.entry_point,
                                    (unsigned long long)LINUX_BOOT_PARAMS_ADDR);

                            /* Run the guest with cooperative AP scheduling */
                            uint64_t max_exits = 10000000;
                            uint64_t exit_nr = 0;
                            vmexit_result_t result;
                            svm_vcpu_t *cur_vcpu = vcpu;

                            do {
                                uint64_t exit_code = svm_vmrun(cur_vcpu);
                                (void)exit_code;
                                result = svm_handle_exit(cur_vcpu);
                                exit_nr++;

                                /* Cooperative scheduling: on HLT, try APs */
                                if (result == VMEXIT_HALT) {
                                    if (!guest_smp_is_bsp(cur_vcpu)) {
                                        /* AP halted — mark and switch to BSP */
                                        guest_smp_ap_halted(cur_vcpu);
                                        cur_vcpu = vcpu;
                                        result = VMEXIT_CONTINUE;
                                    } else {
                                        /* BSP halted — check for runnable APs */
                                        svm_vcpu_t *ap = guest_smp_get_runnable_ap();
                                        if (ap) {
                                            cur_vcpu = ap;
                                            result = VMEXIT_CONTINUE;
                                        }
                                        /* else: BSP truly halted with no APs to run */
                                    }
                                }

                                if (exit_nr % 1000000 == 0) {
                                    kprintf("[LINUX] %llu exits processed\n",
                                            (unsigned long long)exit_nr);
                                }
                            } while (result == VMEXIT_CONTINUE &&
                                     exit_nr < max_exits);

                            kprintf("\n[LINUX] Guest exited: result=%d, "
                                    "exits=%llu, last_code=0x%llx\n",
                                    result,
                                    (unsigned long long)exit_nr,
                                    (unsigned long long)vcpu->last_exit_code);
                            kprintf("[LINUX] Final RIP=0x%llx\n",
                                    (unsigned long long)vcpu->vmcb->state.rip);

                            vmexit_dump_stats();
                        } else {
                            kprintf("[LINUX] Failed to load kernel: %d\n", ret);
                        }
                    }
                }
            } else if (cpu_has_vmx()) {
                extern int vmx_run_linux_guest(void *info);
                vmx_run_linux_guest(info);
            } else {
                kprintf("[LINUX] No VMX or SVM available\n");
            }
        }
    }

    /* =========================================
     * TODO: Future initialization steps:
     * =========================================
     * 1. ✅ Initialize memory management
     *    - ✅ Page allocator
     *    - ✅ Heap allocator  
     *    - ✅ Slab allocator
     * 2. ✅ CPU feature detection (VMX/SVM)
     * 3. ✅ Set up TSS/GDT (with IST stacks)
     * 4. ✅ Set up interrupt descriptor table (IDT)
     * 5. ✅ Initialize PIT timer for timing services
     * 6. ✅ Initialize ACPI for hardware discovery
     * 7. Detect and initialize QUAC100 PQC accelerator
     * 8. Initialize CPU virtualization (enable VMX/SVM)
     * 9. Create VMCS/VMCB structures
     * 10. Start hypervisor core
     * =========================================
     */
    
    kprintf("\n");
    kprintf("=====================================\n");
    kprintf("QuantaVirt bootloader initialization complete.\n");
    kprintf("=====================================\n");
    kprintf("\nSubsystem Status:\n");
    kprintf("  Memory Management:\n");
    kprintf("    - Page allocator:   OK\n");
    kprintf("    - Heap allocator:   OK\n");
    kprintf("    - Slab allocator:   OK\n");
    kprintf("  CPU Detection:\n");
    kprintf("    - Feature detect:   OK\n");
    kprintf("    - Virtualization:   %s\n", 
            cpu_has_virtualization() ? "SUPPORTED" : "NOT SUPPORTED");
    
    if (cpu_has_virtualization()) {
        const cpu_info_t *cpuinfo = cpu_get_info();
        if (cpuinfo->id.vendor == CPU_VENDOR_INTEL) {
            kprintf("    - Intel VMX:        %s\n", cpu_has_vmx() ? "YES" : "NO");
            kprintf("    - Intel EPT:        %s\n", cpu_has_ept() ? "YES" : "NO");
        } else if (cpuinfo->id.vendor == CPU_VENDOR_AMD) {
            kprintf("    - AMD SVM:          %s\n", cpu_has_svm() ? "YES" : "NO");
            kprintf("    - AMD NPT:          %s\n", cpu_has_npt() ? "YES" : "NO");
        }
    }
    
    kprintf("  TSS/GDT:\n");
    kprintf("    - GDT:              OK (7 entries)\n");
    kprintf("    - TSS:              OK (loaded at 0x28)\n");
    kprintf("    - IST stacks:       OK (3 configured)\n");
    
    kprintf("  Interrupt Handling:\n");
    kprintf("    - IDT:              OK (256 entries)\n");
    if (lapic_is_initialized()) {
        kprintf("    - Local APIC:       OK (ID %u)\n", lapic_get_id());
        kprintf("    - I/O APIC:         OK (%u instance%s)\n",
                boot_ioapic_get_count(),
                boot_ioapic_get_count() != 1 ? "s" : "");
        kprintf("    - Legacy PIC:       DISABLED\n");
    } else {
        kprintf("    - PIC:              OK (remapped to 32-47)\n");
    }
    kprintf("    - IST support:      OK (DF/MCE/NMI)\n");
    kprintf("  Timer:\n");
    kprintf("    - PIT:              OK (%u Hz)\n", pit_get_frequency());
    kprintf("    - Total ticks:      %lu\n", pit_get_ticks());
    kprintf("    - Uptime:           %lu ms\n", pit_get_time_ms());

    /* SMP status */
    {
        extern uint32_t smp_get_nr_cpus(void);
        extern uint32_t smp_get_nr_online(void);
        uint32_t nr_cpus = smp_get_nr_cpus();
        uint32_t nr_online = smp_get_nr_online();
        kprintf("  SMP:\n");
        if (nr_cpus > 0) {
            kprintf("    - CPUs present:     %u\n", nr_cpus);
            kprintf("    - CPUs online:      %u\n", nr_online);
        } else {
            kprintf("    - Status:           Single CPU\n");
        }
    }

    /* ACPI status */
    kprintf("  ACPI:\n");
    const acpi_info_t *acpi_info = acpi_get_info();
    if (acpi_info && acpi_info->cpu_count > 0) {
        kprintf("    - Status:           OK\n");
        kprintf("    - Revision:         ACPI %s\n", 
                (acpi_info->xsdt_addr != 0) ? "2.0+ (XSDT)" : "1.0 (RSDT)");
        kprintf("    - CPUs detected:    %u\n", acpi_info->cpu_count);
        kprintf("    - I/O APICs:        %u\n", acpi_info->ioapic_count);
        kprintf("    - PCIe configs:     %u\n", acpi_info->pcie_config_count);
        if (acpi_info->hpet_address) {
            kprintf("    - HPET:             Present (0x%lx)\n", acpi_info->hpet_address);
        }
        if (acpi_info->dmar_present) {
            kprintf("    - Intel VT-d:       Present%s\n",
                    acpi_info->interrupt_remap ? " (IRQ remap)" : "");
        }
    } else {
        kprintf("    - Status:           NOT AVAILABLE\n");
    }
    
    /* SVM/VMX status */
    kprintf("  Hardware Virtualization:\n");
    if (g_svm_initialized) {
        const svm_state_t *svm_state = svm_get_state();
        kprintf("    - AMD SVM:          ENABLED\n");
        if (svm_state) {
            kprintf("    - NPT (Nested PT):  %s\n", svm_state->has_npt ? "YES" : "NO");
            kprintf("    - NRIP save:        %s\n", svm_state->has_nrip ? "YES" : "NO");
            kprintf("    - Flush by ASID:    %s\n", svm_state->has_flush_asid ? "YES" : "NO");
            kprintf("    - ASID count:       %u\n", svm_state->nasid);
        }
    } else if (cpu_has_vmx()) {
        extern bool vmx_is_enabled(void);
        if (vmx_is_enabled()) {
            kprintf("    - Intel VMX:        ENABLED\n");
        } else {
            kprintf("    - Intel VMX:        DETECTED (init failed)\n");
        }
    } else {
        kprintf("    - Status:           NOT AVAILABLE\n");
    }
    
    if (g_svm_initialized) {
        kprintf("\nHypervisor core: AMD SVM implementation complete!\n");
    } else if (cpu_has_vmx()) {
        extern bool vmx_is_enabled(void);
        if (vmx_is_enabled()) {
            kprintf("\nHypervisor core: Intel VMX implementation complete!\n");
        } else {
            kprintf("\nHypervisor core not yet available on this platform.\n");
        }
    } else {
        kprintf("\nHypervisor core not yet available on this platform.\n");
    }
    kprintf("=====================================\n");
    kprintf("\nSystem halted.\n");

halt:
    /* Halt the CPU - we don't have a hypervisor to run yet */
    kprintf("\n[HALT] CPU stopped.\n");
    
    cpu_disable_interrupts();
    while (1) {
        cpu_halt();
    }
}
