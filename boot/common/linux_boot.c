/* ===========================================================================
 * QuantaVirt Hypervisor - Linux Direct Boot Protocol Implementation
 * File: boot/common/linux_boot.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Implements Linux kernel direct boot:
 *   1. Parse bzImage setup header
 *   2. Construct boot_params with E820 map at guest physical 0x10000
 *   3. Copy protected-mode kernel to guest physical 0x100000
 *   4. Place initrd at high address below initrd_addr_max
 *   5. Set up command line at 0x20000
 *
 * Reference: Documentation/arch/x86/boot.rst in Linux source
 * ===========================================================================
 */

#include <boot/pqc_boot_verify.h>
#include <boot/linux_boot.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/types.h>

/* ===========================================================================
 * Module Context for multiboot2 module iteration
 * ===========================================================================
 */

typedef struct {
    uint8_t  *mod0_start;   /* First module (kernel) */
    uint32_t  mod0_size;
    char      mod0_cmdline[256];
    uint8_t  *mod1_start;   /* Second module (initrd) */
    uint32_t  mod1_size;
    int       count;
} module_ctx_t;

static bool is_disk_module(const multiboot2_tag_module_t *mod)
{
    const char *cl = mod->cmdline;
    for (int i = 0; cl[i]; i++)
        if (cl[i] == 'd' && cl[i+1] == 'i' && cl[i+2] == 's' && cl[i+3] == 'k')
            return true;
    return false;
}

static void module_callback(multiboot2_tag_module_t *mod, void *user_data)
{
    module_ctx_t *ctx = (module_ctx_t *)user_data;

    /* The signature manifest and the disk image are not the guest kernel or
     * initrd. (A signed ISO used to boot its signature file as a bzImage.) */
    if (pqc_boot_is_signature_module(mod) || is_disk_module(mod))
        return;

    if (ctx->count == 0) {
        ctx->mod0_start = (uint8_t *)(uintptr_t)mod->mod_start;
        ctx->mod0_size  = mod->mod_end - mod->mod_start;
        /* Copy module command line */
        int i;
        for (i = 0; i < 255 && mod->cmdline[i]; i++)
            ctx->mod0_cmdline[i] = mod->cmdline[i];
        ctx->mod0_cmdline[i] = '\0';
    } else if (ctx->count == 1) {
        ctx->mod1_start = (uint8_t *)(uintptr_t)mod->mod_start;
        ctx->mod1_size  = mod->mod_end - mod->mod_start;
    }
    ctx->count++;
}

/* ===========================================================================
 * API Implementation
 * ===========================================================================
 */

bool linux_boot_has_modules(multiboot2_info_t *mbi)
{
    module_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    multiboot2_foreach_module(mbi, module_callback, &ctx);
    return ctx.count > 0;
}

/* ===========================================================================
 * Internal: core loading logic shared by both entry points
 * ===========================================================================
 */

static int linux_boot_load_core(const uint8_t *bzimage_data, uint32_t bzimage_size,
                                const char *mod_cmdline,
                                const uint8_t *initrd_data, uint32_t initrd_size,
                                uint8_t *guest_mem, uint64_t guest_mem_size,
                                const char *cmdline, linux_boot_info_t *info)
{
    linux_setup_header_t *setup_hdr;
    linux_boot_params_t *bp;
    uint8_t setup_sects;
    uint32_t setup_sz;
    uint32_t kernel_size;
    const uint8_t *kernel_payload;
    uint32_t initrd_addr_max;

    if (!bzimage_data || !guest_mem || !info)
        return -1;

    memset(info, 0, sizeof(*info));

    /* ---------------------------------------------------------------
     * Step 1: Parse bzImage setup header
     * --------------------------------------------------------------- */
    if (bzimage_size < 0x260) {
        kprintf("[LINUX] bzImage too small (%u bytes)\n", bzimage_size);
        return -3;
    }

    setup_hdr = (linux_setup_header_t *)(bzimage_data + 0x1F1);

    if (setup_hdr->header != LINUX_BOOT_MAGIC) {
        kprintf("[LINUX] Invalid bzImage magic: 0x%08x (expected 0x%08x)\n",
                setup_hdr->header, LINUX_BOOT_MAGIC);
        return -4;
    }

    kprintf("[LINUX] bzImage boot protocol version %u.%u\n",
            setup_hdr->version >> 8, setup_hdr->version & 0xFF);

    if (setup_hdr->version < LINUX_BOOT_PROTOCOL_MIN) {
        kprintf("[LINUX] Boot protocol too old (need >= 2.02)\n");
        return -5;
    }

    setup_sects = setup_hdr->setup_sects;
    if (setup_sects == 0)
        setup_sects = 4;

    setup_sz = (setup_sects + 1) * 512;
    kernel_payload = bzimage_data + setup_sz;
    kernel_size = bzimage_size - setup_sz;

    kprintf("[LINUX] Setup sectors: %u (%u bytes), kernel payload: %u bytes\n",
            setup_sects, setup_sz, kernel_size);
    kprintf("[LINUX] code32_start: 0x%08x, loadflags: 0x%02x\n",
            setup_hdr->code32_start, setup_hdr->loadflags);

    /* Always load at standard 1MB address.
     * The kernel will self-relocate to pref_address + init_size - _end
     * during its own startup, which is the expected code path. */
    uint32_t load_addr = LINUX_KERNEL_ADDR;

    if (guest_mem_size < load_addr + kernel_size + (4 * 1024 * 1024)) {
        kprintf("[LINUX] Guest memory too small: %llu bytes\n",
                (unsigned long long)guest_mem_size);
        return -6;
    }

    /* ---------------------------------------------------------------
     * Step 2: Copy kernel to guest physical address
     * --------------------------------------------------------------- */
    kprintf("[LINUX] Loading kernel (%u bytes) to guest 0x%x\n",
            kernel_size, load_addr);
    memcpy(guest_mem + load_addr, kernel_payload, kernel_size);

    info->kernel_addr = load_addr;
    info->kernel_size = kernel_size;
    info->entry_point = load_addr;

    /* ---------------------------------------------------------------
     * Step 3: Place initrd at high address
     * --------------------------------------------------------------- */
    initrd_addr_max = setup_hdr->initrd_addr_max;
    if (initrd_addr_max == 0 || initrd_addr_max > (uint32_t)(guest_mem_size - 1))
        initrd_addr_max = (uint32_t)(guest_mem_size - 1);

    if (initrd_data && initrd_size > 0) {
        uint32_t initrd_start = (initrd_addr_max - initrd_size + 1) & ~0xFFFU;

        if (initrd_start < LINUX_KERNEL_ADDR + kernel_size + 0x100000) {
            kprintf("[LINUX] WARNING: Not enough space for initrd, placing after kernel\n");
            initrd_start = (LINUX_KERNEL_ADDR + kernel_size + 0xFFF) & ~0xFFFU;
        }

        kprintf("[LINUX] Loading initrd (%u bytes) to guest 0x%x\n",
                initrd_size, initrd_start);
        memcpy(guest_mem + initrd_start, initrd_data, initrd_size);

        info->initrd_addr = initrd_start;
        info->initrd_size = initrd_size;
    }

    /* ---------------------------------------------------------------
     * Step 4: Set up command line at 0x20000
     * --------------------------------------------------------------- */
    {
        const char *default_cmdline =
            "console=ttyS0 earlyprintk=serial,ttyS0,115200 nokaslr";

        const char *use_cmdline = cmdline;
        if (!use_cmdline || !use_cmdline[0])
            use_cmdline = mod_cmdline;
        if (!use_cmdline || !use_cmdline[0])
            use_cmdline = default_cmdline;

        char *dst = (char *)(guest_mem + LINUX_CMDLINE_ADDR);
        int i;
        for (i = 0; i < 2047 && use_cmdline[i]; i++)
            dst[i] = use_cmdline[i];
        dst[i] = '\0';

        info->cmdline_addr = LINUX_CMDLINE_ADDR;

        kprintf("[LINUX] Command line: '%s'\n", dst);
    }

    /* ---------------------------------------------------------------
     * Step 5: Build boot_params at 0x10000
     * --------------------------------------------------------------- */
    bp = (linux_boot_params_t *)(guest_mem + LINUX_BOOT_PARAMS_ADDR);
    memset(bp, 0, sizeof(*bp));

    memcpy(&bp->hdr, setup_hdr, sizeof(linux_setup_header_t));

    bp->hdr.type_of_loader = LINUX_LOADER_TYPE;
    bp->hdr.loadflags |= LINUX_LOADFLAGS_LOADED_HIGH | LINUX_LOADFLAGS_CAN_USE_HEAP;
    bp->hdr.heap_end_ptr = 0xFE00;
    bp->hdr.cmd_line_ptr = LINUX_CMDLINE_ADDR;
    bp->hdr.ramdisk_image = (uint32_t)info->initrd_addr;
    bp->hdr.ramdisk_size = (uint32_t)info->initrd_size;

    /* Build E820 memory map */
    {
        int e = 0;

        bp->e820_table[e].addr = 0;
        bp->e820_table[e].size = 0x0009FC00;
        bp->e820_table[e].type = LINUX_E820_RAM;
        e++;

        bp->e820_table[e].addr = 0x0009FC00;
        bp->e820_table[e].size = 0x00060400;
        bp->e820_table[e].type = LINUX_E820_RESERVED;
        e++;

        bp->e820_table[e].addr = 0x00100000;
        bp->e820_table[e].size = guest_mem_size - 0x00100000;
        bp->e820_table[e].type = LINUX_E820_RAM;
        e++;

        bp->e820_entries = (uint8_t)e;
    }

    info->boot_params_addr = LINUX_BOOT_PARAMS_ADDR;
    info->guest_mem_size = guest_mem_size;

    /* ---------------------------------------------------------------
     * Step 6: Set up a minimal boot GDT at 0x1000
     * --------------------------------------------------------------- */
    {
        uint64_t *gdt = (uint64_t *)(guest_mem + LINUX_GDT_ADDR);

        gdt[0] = 0;
        gdt[1] = 0x00CF9A000000FFFFULL;
        gdt[2] = 0x00CF92000000FFFFULL;
    }

    kprintf("[LINUX] Boot setup complete:\n");
    kprintf("        boot_params: 0x%08x\n", LINUX_BOOT_PARAMS_ADDR);
    kprintf("        cmdline:     0x%08x\n", LINUX_CMDLINE_ADDR);
    kprintf("        kernel:      0x%08x (%u bytes)\n",
            LINUX_KERNEL_ADDR, kernel_size);
    if (info->initrd_size > 0) {
        kprintf("        initrd:      0x%08llx (%llu bytes)\n",
                (unsigned long long)info->initrd_addr,
                (unsigned long long)info->initrd_size);
    }
    kprintf("        E820 entries: %d\n", bp->e820_entries);
    kprintf("        Guest RAM:   %llu MB\n",
            (unsigned long long)(guest_mem_size / (1024 * 1024)));

    return 0;
}

/* ===========================================================================
 * Public API: load from raw buffers (pre-saved module data)
 * ===========================================================================
 */

int linux_boot_load_raw(const uint8_t *kernel_data, uint32_t kernel_size,
                        const char *kernel_cmdline,
                        const uint8_t *initrd_data, uint32_t initrd_size,
                        uint8_t *guest_mem, uint64_t guest_mem_size,
                        const char *cmdline, linux_boot_info_t *info)
{
    kprintf("[LINUX] Loading from pre-saved buffers: kernel %u bytes, initrd %u bytes\n",
            kernel_size, initrd_size);
    return linux_boot_load_core(kernel_data, kernel_size, kernel_cmdline,
                                initrd_data, initrd_size,
                                guest_mem, guest_mem_size, cmdline, info);
}

/* ===========================================================================
 * Public API: load from multiboot2 modules
 * ===========================================================================
 */

int linux_boot_load(multiboot2_info_t *mbi, uint8_t *guest_mem,
                    uint64_t guest_mem_size, const char *cmdline,
                    linux_boot_info_t *info)
{
    module_ctx_t mods;

    if (!mbi || !guest_mem || !info)
        return -1;

    memset(&mods, 0, sizeof(mods));
    multiboot2_foreach_module(mbi, module_callback, &mods);

    if (mods.count == 0) {
        kprintf("[LINUX] No modules found in multiboot2 info\n");
        return -2;
    }

    kprintf("[LINUX] Found %d module(s)\n", mods.count);

    return linux_boot_load_core(
        mods.mod0_start, mods.mod0_size,
        mods.mod0_cmdline[0] ? mods.mod0_cmdline : NULL,
        (mods.count >= 2) ? mods.mod1_start : NULL,
        (mods.count >= 2) ? mods.mod1_size : 0,
        guest_mem, guest_mem_size, cmdline, info);
}
