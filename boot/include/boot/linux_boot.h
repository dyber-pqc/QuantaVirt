/* ===========================================================================
 * QuantaVirt Hypervisor - Linux Direct Boot Protocol
 * File: boot/include/boot/linux_boot.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Linux kernel direct boot support using the x86 boot protocol.
 * Parses bzImage setup header, constructs boot_params, loads kernel and
 * initrd from GRUB2 multiboot2 modules.
 *
 * Reference: Documentation/arch/x86/boot.rst in Linux source
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_LINUX_BOOT_H
#define QUANTAVIRT_BOOT_LINUX_BOOT_H

#include <boot/types.h>
#include <boot/multiboot2.h>

/* ===========================================================================
 * Linux Boot Protocol Constants
 * ===========================================================================
 */

/* Magic number at offset 0x202 in setup header */
#define LINUX_BOOT_MAGIC            0x53726448  /* "HdrS" */

/* Boot protocol versions */
#define LINUX_BOOT_PROTOCOL_MIN     0x0202  /* Minimum we support */

/* Load flags (offset 0x211) */
#define LINUX_LOADFLAGS_LOADED_HIGH (1 << 0)  /* Kernel loaded at 0x100000 */
#define LINUX_LOADFLAGS_CAN_USE_HEAP (1 << 7) /* Can use heap */

/* Type of loader identifier */
#define LINUX_LOADER_TYPE           0xFF    /* Undefined/other */

/* Guest physical memory layout */
#define LINUX_BOOT_PARAMS_ADDR      0x00010000  /* boot_params at 64KB */
#define LINUX_CMDLINE_ADDR          0x00020000  /* Command line at 128KB */
#define LINUX_KERNEL_ADDR           0x00100000  /* Protected-mode kernel at 1MB */
#define LINUX_GDT_ADDR              0x00001000  /* Boot GDT at 4KB */

/* E820 memory types */
#define LINUX_E820_RAM              1
#define LINUX_E820_RESERVED         2
#define LINUX_E820_ACPI             3
#define LINUX_E820_NVS              4

#define LINUX_E820_MAX_ENTRIES      128

/* ===========================================================================
 * Linux Boot Protocol Structures
 * ===========================================================================
 */

/**
 * Linux setup header (at offset 0x1F1 in bzImage)
 * See Documentation/arch/x86/boot.rst
 */
typedef struct {
    uint8_t  setup_sects;           /* 0x1F1: Setup sectors */
    uint16_t root_flags;            /* 0x1F2: Root flags */
    uint32_t syssize;               /* 0x1F4: Size of protected-mode code (16-byte units) */
    uint16_t ram_size;              /* 0x1F8: DO NOT USE */
    uint16_t vid_mode;              /* 0x1FA: Video mode */
    uint16_t root_dev;              /* 0x1FC: Root device */
    uint16_t boot_flag;             /* 0x1FE: 0xAA55 */
    /* -- offset 0x200 -- */
    uint16_t jump;                  /* 0x200: Jump instruction */
    uint32_t header;                /* 0x202: "HdrS" magic */
    uint16_t version;               /* 0x206: Boot protocol version */
    uint32_t realmode_swtch;        /* 0x208: Real-mode switch */
    uint16_t start_sys_seg;         /* 0x20C: Obsolete */
    uint16_t kernel_version;        /* 0x20E: Kernel version string offset */
    uint8_t  type_of_loader;        /* 0x210: Boot loader ID */
    uint8_t  loadflags;             /* 0x211: Load flags */
    uint16_t setup_move_size;       /* 0x212: Move size */
    uint32_t code32_start;          /* 0x214: Protected-mode entry point */
    uint32_t ramdisk_image;         /* 0x218: Initrd load address */
    uint32_t ramdisk_size;          /* 0x21C: Initrd size */
    uint32_t bootsect_kludge;       /* 0x220: DO NOT USE */
    uint16_t heap_end_ptr;          /* 0x224: Heap end pointer */
    uint8_t  ext_loader_ver;        /* 0x226: Extended loader version */
    uint8_t  ext_loader_type;       /* 0x227: Extended loader type */
    uint32_t cmd_line_ptr;          /* 0x228: Command line pointer */
    uint32_t initrd_addr_max;       /* 0x22C: Maximum initrd address */
    uint32_t kernel_alignment;      /* 0x230: Kernel alignment */
    uint8_t  relocatable_kernel;    /* 0x234: Relocatable kernel */
    uint8_t  min_alignment;         /* 0x235: Minimum alignment (2^n) */
    uint16_t xloadflags;            /* 0x236: Extended load flags */
    uint32_t cmdline_size;          /* 0x238: Maximum cmdline size */
    uint32_t hardware_subarch;      /* 0x23C: Hardware sub-architecture */
    uint64_t hardware_subarch_data; /* 0x240: Sub-architecture data */
    uint32_t payload_offset;        /* 0x248: Payload offset */
    uint32_t payload_length;        /* 0x24C: Payload length */
    uint64_t setup_data;            /* 0x250: Setup data linked list */
    uint64_t pref_address;          /* 0x258: Preferred load address */
    uint32_t init_size;             /* 0x260: Init size */
    uint32_t handover_offset;       /* 0x264: EFI handover offset */
} PACKED linux_setup_header_t;

/**
 * E820 memory map entry for Linux boot_params
 */
typedef struct {
    uint64_t addr;
    uint64_t size;
    uint32_t type;
} PACKED linux_e820_entry_t;

/**
 * Linux boot_params structure (simplified)
 * Full structure is 4096 bytes; we populate only essential fields.
 */
typedef struct {
    /* 0x000-0x01F: Screen info (zeroed) */
    uint8_t  screen_info[64];
    /* 0x040-0x04F: APM BIOS info (zeroed) */
    uint8_t  apm_bios[20];
    uint8_t  _pad0[4];
    /* 0x058: tboot_addr */
    uint64_t tboot_addr;
    /* 0x060: ist_info */
    uint8_t  ist_info[16];
    /* 0x070: acpi_rsdp_addr */
    uint64_t acpi_rsdp_addr;
    uint8_t  _pad1[8];
    /* 0x080-0x08F: HD0/HD1 info (zeroed) */
    uint8_t  hd_info[32];
    /* 0x0A0: sys_desc_table */
    uint8_t  sys_desc_table[16];
    /* 0x0B0: olpc_ofw_header */
    uint8_t  olpc_ofw_header[16];
    /* 0x0C0: ext_ramdisk fields */
    uint32_t ext_ramdisk_image;     /* 0x0C0 */
    uint32_t ext_ramdisk_size;      /* 0x0C4 */
    uint32_t ext_cmd_line_ptr;      /* 0x0C8 */
    uint8_t  _pad2[116];
    /* 0x140: edid_info */
    uint8_t  edid_info[128];
    /* 0x1C0: efi_info */
    uint8_t  efi_info[32];
    /* 0x1E0: alt_mem_k */
    uint32_t alt_mem_k;
    /* 0x1E4: scratch */
    uint32_t scratch;
    /* 0x1E8: e820_entries */
    uint8_t  e820_entries;
    /* 0x1E9: eddbuf_entries */
    uint8_t  eddbuf_entries;
    /* 0x1EA: edd_mbr_sig_buf_entries */
    uint8_t  edd_mbr_sig_buf_entries;
    /* 0x1EB: kbd_status */
    uint8_t  kbd_status;
    /* 0x1EC: secure_boot */
    uint8_t  secure_boot;
    uint8_t  _pad3[2];
    /* 0x1EF: sentinel */
    uint8_t  sentinel;
    uint8_t  _pad4[1];
    /* 0x1F1: setup header (embedded) */
    linux_setup_header_t hdr;
    uint8_t  _pad5[104];
    /* 0x2D0: e820_table */
    linux_e820_entry_t e820_table[LINUX_E820_MAX_ENTRIES];
    uint8_t  _pad6[816];
} PACKED linux_boot_params_t;

/* Verify boot_params is exactly 4096 bytes */
_Static_assert(sizeof(linux_boot_params_t) == 4096,
    "linux_boot_params_t must be 4096 bytes");

/**
 * Information returned after loading Linux kernel
 */
typedef struct {
    uint64_t kernel_addr;       /* Guest physical address of kernel */
    uint64_t kernel_size;       /* Size of loaded kernel */
    uint64_t initrd_addr;       /* Guest physical address of initrd (0 if none) */
    uint64_t initrd_size;       /* Size of initrd */
    uint64_t boot_params_addr;  /* Guest physical address of boot_params */
    uint64_t cmdline_addr;      /* Guest physical address of command line */
    uint64_t guest_mem_size;    /* Total guest memory size */
    uint32_t entry_point;       /* Protected-mode entry point */
} linux_boot_info_t;

/* ===========================================================================
 * API Functions
 * ===========================================================================
 */

/**
 * Load Linux kernel and optional initrd from multiboot2 modules into
 * guest physical memory.
 *
 * Module 0 (first module2 tag) = Linux bzImage
 * Module 1 (second module2 tag) = initrd/initramfs (optional)
 *
 * The guest memory region must already be allocated and identity-mapped
 * via NPT. This function copies kernel and initrd into the guest's
 * physical address space and constructs boot_params at 0x10000.
 *
 * @param mbi           Multiboot2 info pointer
 * @param guest_mem     Host virtual address of guest memory base (= HPA for identity map)
 * @param guest_mem_size Size of guest memory in bytes
 * @param cmdline       Kernel command line (NULL for default)
 * @param info          Output: filled with load addresses
 * @return              0 on success, negative error code on failure
 */
int linux_boot_load(multiboot2_info_t *mbi, uint8_t *guest_mem,
                    uint64_t guest_mem_size, const char *cmdline,
                    linux_boot_info_t *info);

/**
 * Load Linux kernel and optional initrd from pre-saved raw buffers
 * into guest physical memory.
 *
 * Use this when module data has been copied to temporary buffers before
 * guest memory allocation (to avoid overlap with multiboot2 modules).
 *
 * @param kernel_data   Pointer to bzImage data
 * @param kernel_size   Size of bzImage in bytes
 * @param kernel_cmdline Module command line (from multiboot2 tag, may be NULL)
 * @param initrd_data   Pointer to initrd data (NULL if none)
 * @param initrd_size   Size of initrd in bytes (0 if none)
 * @param guest_mem     Host virtual address of guest memory base
 * @param guest_mem_size Size of guest memory in bytes
 * @param cmdline       Kernel command line override (NULL to use kernel_cmdline or default)
 * @param info          Output: filled with load addresses
 * @return              0 on success, negative error code on failure
 */
int linux_boot_load_raw(const uint8_t *kernel_data, uint32_t kernel_size,
                        const char *kernel_cmdline,
                        const uint8_t *initrd_data, uint32_t initrd_size,
                        uint8_t *guest_mem, uint64_t guest_mem_size,
                        const char *cmdline, linux_boot_info_t *info);

/**
 * Check if multiboot2 info contains Linux kernel modules.
 *
 * @param mbi           Multiboot2 info pointer
 * @return              true if at least one module is present
 */
bool linux_boot_has_modules(multiboot2_info_t *mbi);

#endif /* QUANTAVIRT_BOOT_LINUX_BOOT_H */
