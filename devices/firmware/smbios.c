/* ===========================================================================
 * QuantaVirt Hypervisor - SMBIOS Table Builder
 * File: devices/firmware/smbios.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Constructs SMBIOS (System Management BIOS) tables for guest VMs.
 *
 * SMBIOS Overview:
 *   - Standard for presenting system information to OS
 *   - Used by dmidecode, Windows WMI, etc.
 *   - Version 3.0+ uses 64-bit entry point
 *
 * Table Types Generated:
 *   Type 0:  BIOS Information
 *   Type 1:  System Information
 *   Type 2:  Baseboard Information
 *   Type 3:  System Enclosure
 *   Type 4:  Processor Information
 *   Type 16: Physical Memory Array
 *   Type 17: Memory Device
 *   Type 19: Memory Array Mapped Address
 *   Type 32: System Boot Information
 *   Type 127: End of Table
 *
 * Memory Layout:
 *   Entry point at 0xF0000 (legacy) or in EFI config table
 *   Tables immediately follow entry point
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* SMBIOS anchors */
#define SMBIOS_ANCHOR_21        "_SM_"
#define SMBIOS_ANCHOR_30        "_SM3_"

/* SMBIOS versions */
#define SMBIOS_VERSION_MAJOR    3
#define SMBIOS_VERSION_MINOR    0

/* Table types */
#define SMBIOS_TYPE_BIOS        0
#define SMBIOS_TYPE_SYSTEM      1
#define SMBIOS_TYPE_BASEBOARD   2
#define SMBIOS_TYPE_CHASSIS     3
#define SMBIOS_TYPE_PROCESSOR   4
#define SMBIOS_TYPE_CACHE       7
#define SMBIOS_TYPE_SLOTS       9
#define SMBIOS_TYPE_OEM         11
#define SMBIOS_TYPE_PHYS_MEM    16
#define SMBIOS_TYPE_MEM_DEVICE  17
#define SMBIOS_TYPE_MEM_MAPPED  19
#define SMBIOS_TYPE_BOOT        32
#define SMBIOS_TYPE_END         127

/* BIOS characteristics */
#define BIOS_CHAR_NOT_SUPPORTED     (1ULL << 3)
#define BIOS_CHAR_ISA               (1ULL << 4)
#define BIOS_CHAR_PCI               (1ULL << 7)
#define BIOS_CHAR_PNP               (1ULL << 9)
#define BIOS_CHAR_APM               (1ULL << 10)
#define BIOS_CHAR_FLASH             (1ULL << 11)
#define BIOS_CHAR_SHADOW            (1ULL << 12)
#define BIOS_CHAR_BOOT_CD           (1ULL << 15)
#define BIOS_CHAR_BOOT_SELECT       (1ULL << 16)
#define BIOS_CHAR_EDD               (1ULL << 19)
#define BIOS_CHAR_ACPI              (1ULL << 24)
#define BIOS_CHAR_USB_LEGACY        (1ULL << 25)
#define BIOS_CHAR_UEFI              (1ULL << 27)
#define BIOS_CHAR_VM                (1ULL << 28)

/* BIOS extended characteristics */
#define BIOS_EXT_ACPI               (1 << 0)
#define BIOS_EXT_USB_LEGACY         (1 << 1)
#define BIOS_EXT_BOOT_NET           (1 << 5)
#define BIOS_EXT_UEFI               (1 << 7)
#define BIOS_EXT_VM                 (1 << 8)

/* Chassis types */
#define CHASSIS_DESKTOP             3
#define CHASSIS_TOWER               7
#define CHASSIS_RACK                17
#define CHASSIS_VM                  1   /* Other */

/* Processor types */
#define PROC_TYPE_CENTRAL           3
#define PROC_FAMILY_OTHER           1
#define PROC_FAMILY_XEON            0xB3
#define PROC_UPGRADE_NONE           6
#define PROC_STATUS_ENABLED         0x41

/* Memory types */
#define MEM_TYPE_DDR4               0x1A
#define MEM_TYPE_DDR5               0x22
#define MEM_FORM_DIMM               0x09
#define MEM_FORM_SODIMM             0x0D

/* Default strings */
#define SMBIOS_VENDOR           "QuantaVirt"
#define SMBIOS_BIOS_VERSION     "1.0.0"
#define SMBIOS_BIOS_DATE        "01/01/2024"
#define SMBIOS_MANUFACTURER     "Dyber, Inc."
#define SMBIOS_PRODUCT          "Virtual Machine"
#define SMBIOS_PRODUCT_FAMILY   "QuantaVirt"
#define SMBIOS_SKU              "QVIRT-001"
#define SMBIOS_BOARD_NAME       "Virtual Board"
#define SMBIOS_CHASSIS_NAME     "Virtual Chassis"
#define SMBIOS_PROC_MANUFACTURER "QuantaVirt CPU"
#define SMBIOS_PROC_VERSION     "Virtual Processor"

/* Limits */
#define SMBIOS_MAX_TABLES       64
#define SMBIOS_MAX_STRINGS      16
#define SMBIOS_STRING_MAX_LEN   64

/* ===========================================================================
 * Entry Point Structures
 * ===========================================================================
 */

/* SMBIOS 2.1 32-bit Entry Point */
typedef struct smbios_21_entry {
    char        anchor[4];          /* "_SM_" */
    uint8_t     checksum;
    uint8_t     length;             /* 0x1F */
    uint8_t     major_version;
    uint8_t     minor_version;
    uint16_t    max_struct_size;
    uint8_t     revision;
    uint8_t     formatted[5];
    char        intermediate_anchor[5]; /* "_DMI_" */
    uint8_t     intermediate_checksum;
    uint16_t    table_length;
    uint32_t    table_address;
    uint16_t    struct_count;
    uint8_t     bcd_revision;
} __attribute__((packed)) smbios_21_entry_t;

/* SMBIOS 3.0 64-bit Entry Point */
typedef struct smbios_30_entry {
    char        anchor[5];          /* "_SM3_" */
    uint8_t     checksum;
    uint8_t     length;             /* 0x18 */
    uint8_t     major_version;
    uint8_t     minor_version;
    uint8_t     docrev;
    uint8_t     revision;
    uint8_t     reserved;
    uint32_t    table_max_size;
    uint64_t    table_address;
} __attribute__((packed)) smbios_30_entry_t;

/* Generic table header */
typedef struct smbios_header {
    uint8_t     type;
    uint8_t     length;
    uint16_t    handle;
} __attribute__((packed)) smbios_header_t;

/* ===========================================================================
 * Table Structures
 * ===========================================================================
 */

/* Type 0: BIOS Information */
typedef struct smbios_type0 {
    smbios_header_t header;
    uint8_t     vendor;             /* String index */
    uint8_t     bios_version;       /* String index */
    uint16_t    bios_start_segment;
    uint8_t     bios_release_date;  /* String index */
    uint8_t     bios_rom_size;
    uint64_t    bios_characteristics;
    uint8_t     bios_char_ext[2];
    uint8_t     system_bios_major;
    uint8_t     system_bios_minor;
    uint8_t     ec_firmware_major;
    uint8_t     ec_firmware_minor;
    uint16_t    extended_rom_size;
} __attribute__((packed)) smbios_type0_t;

/* Type 1: System Information */
typedef struct smbios_type1 {
    smbios_header_t header;
    uint8_t     manufacturer;       /* String index */
    uint8_t     product_name;       /* String index */
    uint8_t     version;            /* String index */
    uint8_t     serial_number;      /* String index */
    uint8_t     uuid[16];
    uint8_t     wakeup_type;
    uint8_t     sku_number;         /* String index */
    uint8_t     family;             /* String index */
} __attribute__((packed)) smbios_type1_t;

/* Type 2: Baseboard Information */
typedef struct smbios_type2 {
    smbios_header_t header;
    uint8_t     manufacturer;
    uint8_t     product;
    uint8_t     version;
    uint8_t     serial_number;
    uint8_t     asset_tag;
    uint8_t     feature_flags;
    uint8_t     location;
    uint16_t    chassis_handle;
    uint8_t     board_type;
    uint8_t     contained_count;
} __attribute__((packed)) smbios_type2_t;

/* Type 3: Chassis Information */
typedef struct smbios_type3 {
    smbios_header_t header;
    uint8_t     manufacturer;
    uint8_t     type;
    uint8_t     version;
    uint8_t     serial_number;
    uint8_t     asset_tag;
    uint8_t     boot_state;
    uint8_t     power_state;
    uint8_t     thermal_state;
    uint8_t     security_status;
    uint32_t    oem_defined;
    uint8_t     height;
    uint8_t     num_power_cords;
    uint8_t     contained_count;
    uint8_t     contained_length;
} __attribute__((packed)) smbios_type3_t;

/* Type 4: Processor Information */
typedef struct smbios_type4 {
    smbios_header_t header;
    uint8_t     socket_designation;
    uint8_t     processor_type;
    uint8_t     processor_family;
    uint8_t     processor_manufacturer;
    uint64_t    processor_id;
    uint8_t     processor_version;
    uint8_t     voltage;
    uint16_t    external_clock;
    uint16_t    max_speed;
    uint16_t    current_speed;
    uint8_t     status;
    uint8_t     processor_upgrade;
    uint16_t    l1_cache_handle;
    uint16_t    l2_cache_handle;
    uint16_t    l3_cache_handle;
    uint8_t     serial_number;
    uint8_t     asset_tag;
    uint8_t     part_number;
    uint8_t     core_count;
    uint8_t     core_enabled;
    uint8_t     thread_count;
    uint16_t    processor_characteristics;
    uint16_t    processor_family2;
    uint16_t    core_count2;
    uint16_t    core_enabled2;
    uint16_t    thread_count2;
} __attribute__((packed)) smbios_type4_t;

/* Type 16: Physical Memory Array */
typedef struct smbios_type16 {
    smbios_header_t header;
    uint8_t     location;
    uint8_t     use;
    uint8_t     error_correction;
    uint32_t    maximum_capacity;
    uint16_t    error_handle;
    uint16_t    num_devices;
    uint64_t    extended_capacity;
} __attribute__((packed)) smbios_type16_t;

/* Type 17: Memory Device */
typedef struct smbios_type17 {
    smbios_header_t header;
    uint16_t    physical_array_handle;
    uint16_t    error_handle;
    uint16_t    total_width;
    uint16_t    data_width;
    uint16_t    size;               /* In MB or KB */
    uint8_t     form_factor;
    uint8_t     device_set;
    uint8_t     device_locator;
    uint8_t     bank_locator;
    uint8_t     memory_type;
    uint16_t    type_detail;
    uint16_t    speed;
    uint8_t     manufacturer;
    uint8_t     serial_number;
    uint8_t     asset_tag;
    uint8_t     part_number;
    uint8_t     attributes;
    uint32_t    extended_size;
    uint16_t    configured_speed;
    uint16_t    min_voltage;
    uint16_t    max_voltage;
    uint16_t    configured_voltage;
    uint8_t     memory_technology;
    uint16_t    operating_mode;
    uint8_t     firmware_version;
    uint16_t    module_manufacturer_id;
    uint16_t    module_product_id;
    uint16_t    controller_manufacturer_id;
    uint16_t    controller_product_id;
    uint64_t    non_volatile_size;
    uint64_t    volatile_size;
    uint64_t    cache_size;
    uint64_t    logical_size;
} __attribute__((packed)) smbios_type17_t;

/* Type 19: Memory Array Mapped Address */
typedef struct smbios_type19 {
    smbios_header_t header;
    uint32_t    starting_address;
    uint32_t    ending_address;
    uint16_t    array_handle;
    uint8_t     partition_width;
    uint64_t    extended_starting;
    uint64_t    extended_ending;
} __attribute__((packed)) smbios_type19_t;

/* Type 32: System Boot Information */
typedef struct smbios_type32 {
    smbios_header_t header;
    uint8_t     reserved[6];
    uint8_t     boot_status;
} __attribute__((packed)) smbios_type32_t;

/* Type 127: End of Table */
typedef struct smbios_type127 {
    smbios_header_t header;
} __attribute__((packed)) smbios_type127_t;

/* ===========================================================================
 * Builder Context
 * ===========================================================================
 */

typedef struct smbios_builder {
    /* Output buffer */
    uint8_t         *buffer;
    size_t          buffer_size;
    uint8_t         *table_ptr;
    
    /* Handle counter */
    uint16_t        next_handle;
    
    /* Table tracking */
    uint16_t        table_count;
    uint16_t        max_struct_size;
    
    /* Saved handles */
    uint16_t        chassis_handle;
    uint16_t        phys_mem_handle;
    
    /* VM configuration */
    uint8_t         uuid[16];
    int             num_cpus;
    int             cores_per_cpu;
    int             threads_per_core;
    uint64_t        ram_size;
    int             num_dimms;
    uint16_t        cpu_speed_mhz;
    uint16_t        mem_speed_mhz;
    
    /* Custom strings */
    const char      *vendor;
    const char      *product;
    const char      *version;
    const char      *serial;
    const char      *sku;
    const char      *family;
    
} smbios_builder_t;

/* ===========================================================================
 * String Handling
 * ===========================================================================
 */

/**
 * Add string to table, return string index (1-based)
 */
static int smbios_add_string(uint8_t **ptr, const char *str)
{
    static int index = 0;
    size_t len;
    
    if (!str || !*str) {
        return 0;  /* Empty string */
    }
    
    len = strlen(str);
    if (len > SMBIOS_STRING_MAX_LEN) {
        len = SMBIOS_STRING_MAX_LEN;
    }
    
    memcpy(*ptr, str, len);
    (*ptr)[len] = '\0';
    *ptr += len + 1;
    
    return ++index;
}

/**
 * Terminate string section
 */
static void smbios_end_strings(uint8_t **ptr, int string_count)
{
    if (string_count == 0) {
        /* Need at least one null terminator */
        **ptr = '\0';
        (*ptr)++;
    }
    /* Final null terminator */
    **ptr = '\0';
    (*ptr)++;
}

/* ===========================================================================
 * Table Builders
 * ===========================================================================
 */

/**
 * Build Type 0: BIOS Information
 */
static void smbios_build_type0(smbios_builder_t *sb)
{
    smbios_type0_t *t = (smbios_type0_t *)sb->table_ptr;
    uint8_t *str_ptr;
    int str_count = 0;
    size_t struct_size;
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_BIOS;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    str_ptr = (uint8_t *)(t + 1);
    
    t->vendor = smbios_add_string(&str_ptr, sb->vendor ? sb->vendor : SMBIOS_VENDOR);
    str_count++;
    t->bios_version = smbios_add_string(&str_ptr, SMBIOS_BIOS_VERSION);
    str_count++;
    t->bios_release_date = smbios_add_string(&str_ptr, SMBIOS_BIOS_DATE);
    str_count++;
    
    t->bios_start_segment = 0xE800;  /* Typical location */
    t->bios_rom_size = 0xFF;  /* Extended size used */
    
    t->bios_characteristics = BIOS_CHAR_PCI |
                              BIOS_CHAR_PNP |
                              BIOS_CHAR_FLASH |
                              BIOS_CHAR_BOOT_CD |
                              BIOS_CHAR_BOOT_SELECT |
                              BIOS_CHAR_EDD |
                              BIOS_CHAR_ACPI |
                              BIOS_CHAR_USB_LEGACY |
                              BIOS_CHAR_UEFI |
                              BIOS_CHAR_VM;
    
    t->bios_char_ext[0] = BIOS_EXT_ACPI | BIOS_EXT_USB_LEGACY | BIOS_EXT_UEFI;
    t->bios_char_ext[1] = 0;
    
    t->system_bios_major = 1;
    t->system_bios_minor = 0;
    t->extended_rom_size = 16 * 1024;  /* 16MB */
    
    smbios_end_strings(&str_ptr, str_count);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 1: System Information
 */
static void smbios_build_type1(smbios_builder_t *sb)
{
    smbios_type1_t *t = (smbios_type1_t *)sb->table_ptr;
    uint8_t *str_ptr;
    int str_count = 0;
    size_t struct_size;
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_SYSTEM;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    str_ptr = (uint8_t *)(t + 1);
    
    t->manufacturer = smbios_add_string(&str_ptr, 
        sb->vendor ? sb->vendor : SMBIOS_MANUFACTURER);
    str_count++;
    t->product_name = smbios_add_string(&str_ptr,
        sb->product ? sb->product : SMBIOS_PRODUCT);
    str_count++;
    t->version = smbios_add_string(&str_ptr,
        sb->version ? sb->version : "1.0");
    str_count++;
    t->serial_number = smbios_add_string(&str_ptr,
        sb->serial ? sb->serial : "0000-0000-0000-0000");
    str_count++;
    t->sku_number = smbios_add_string(&str_ptr,
        sb->sku ? sb->sku : SMBIOS_SKU);
    str_count++;
    t->family = smbios_add_string(&str_ptr,
        sb->family ? sb->family : SMBIOS_PRODUCT_FAMILY);
    str_count++;
    
    memcpy(t->uuid, sb->uuid, 16);
    t->wakeup_type = 6;  /* Power switch */
    
    smbios_end_strings(&str_ptr, str_count);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 2: Baseboard Information
 */
static void smbios_build_type2(smbios_builder_t *sb)
{
    smbios_type2_t *t = (smbios_type2_t *)sb->table_ptr;
    uint8_t *str_ptr;
    int str_count = 0;
    size_t struct_size;
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_BASEBOARD;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    str_ptr = (uint8_t *)(t + 1);
    
    t->manufacturer = smbios_add_string(&str_ptr, SMBIOS_MANUFACTURER);
    str_count++;
    t->product = smbios_add_string(&str_ptr, SMBIOS_BOARD_NAME);
    str_count++;
    t->version = smbios_add_string(&str_ptr, "1.0");
    str_count++;
    t->serial_number = smbios_add_string(&str_ptr, "N/A");
    str_count++;
    
    t->feature_flags = 0x01;  /* Hosting board */
    t->chassis_handle = sb->chassis_handle;
    t->board_type = 0x0A;  /* Motherboard */
    
    smbios_end_strings(&str_ptr, str_count);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 3: Chassis Information
 */
static void smbios_build_type3(smbios_builder_t *sb)
{
    smbios_type3_t *t = (smbios_type3_t *)sb->table_ptr;
    uint8_t *str_ptr;
    int str_count = 0;
    size_t struct_size;
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_CHASSIS;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    sb->chassis_handle = t->header.handle;
    
    str_ptr = (uint8_t *)(t + 1);
    
    t->manufacturer = smbios_add_string(&str_ptr, SMBIOS_MANUFACTURER);
    str_count++;
    t->version = smbios_add_string(&str_ptr, "1.0");
    str_count++;
    t->serial_number = smbios_add_string(&str_ptr, "N/A");
    str_count++;
    
    t->type = CHASSIS_VM;
    t->boot_state = 3;      /* Safe */
    t->power_state = 3;     /* Safe */
    t->thermal_state = 3;   /* Safe */
    t->security_status = 3; /* None */
    
    smbios_end_strings(&str_ptr, str_count);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 4: Processor Information
 */
static void smbios_build_type4(smbios_builder_t *sb, int cpu_index)
{
    smbios_type4_t *t = (smbios_type4_t *)sb->table_ptr;
    uint8_t *str_ptr;
    int str_count = 0;
    size_t struct_size;
    char socket_name[32];
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_PROCESSOR;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    str_ptr = (uint8_t *)(t + 1);
    
    snprintf(socket_name, sizeof(socket_name), "CPU%d", cpu_index);
    t->socket_designation = smbios_add_string(&str_ptr, socket_name);
    str_count++;
    t->processor_manufacturer = smbios_add_string(&str_ptr, SMBIOS_PROC_MANUFACTURER);
    str_count++;
    t->processor_version = smbios_add_string(&str_ptr, SMBIOS_PROC_VERSION);
    str_count++;
    t->serial_number = smbios_add_string(&str_ptr, "N/A");
    str_count++;
    
    t->processor_type = PROC_TYPE_CENTRAL;
    t->processor_family = PROC_FAMILY_OTHER;
    t->processor_id = 0x0000000000000000ULL;  /* Could use CPUID */
    t->voltage = 0x80 | 12;  /* 1.2V */
    t->external_clock = 100;  /* 100 MHz */
    t->max_speed = sb->cpu_speed_mhz;
    t->current_speed = sb->cpu_speed_mhz;
    t->status = PROC_STATUS_ENABLED;
    t->processor_upgrade = PROC_UPGRADE_NONE;
    t->l1_cache_handle = 0xFFFF;
    t->l2_cache_handle = 0xFFFF;
    t->l3_cache_handle = 0xFFFF;
    
    t->core_count = sb->cores_per_cpu;
    t->core_enabled = sb->cores_per_cpu;
    t->thread_count = sb->cores_per_cpu * sb->threads_per_core;
    t->processor_characteristics = 0x04;  /* 64-bit capable */
    
    t->core_count2 = sb->cores_per_cpu;
    t->core_enabled2 = sb->cores_per_cpu;
    t->thread_count2 = sb->cores_per_cpu * sb->threads_per_core;
    
    smbios_end_strings(&str_ptr, str_count);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 16: Physical Memory Array
 */
static void smbios_build_type16(smbios_builder_t *sb)
{
    smbios_type16_t *t = (smbios_type16_t *)sb->table_ptr;
    uint8_t *str_ptr;
    size_t struct_size;
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_PHYS_MEM;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    sb->phys_mem_handle = t->header.handle;
    
    t->location = 3;        /* System board */
    t->use = 3;             /* System memory */
    t->error_correction = 3; /* None */
    t->maximum_capacity = 0x80000000;  /* Use extended */
    t->error_handle = 0xFFFF;
    t->num_devices = sb->num_dimms;
    t->extended_capacity = sb->ram_size;
    
    str_ptr = (uint8_t *)(t + 1);
    smbios_end_strings(&str_ptr, 0);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 17: Memory Device
 */
static void smbios_build_type17(smbios_builder_t *sb, int dimm_index,
                                uint64_t dimm_size)
{
    smbios_type17_t *t = (smbios_type17_t *)sb->table_ptr;
    uint8_t *str_ptr;
    int str_count = 0;
    size_t struct_size;
    char dimm_name[32];
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_MEM_DEVICE;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    str_ptr = (uint8_t *)(t + 1);
    
    snprintf(dimm_name, sizeof(dimm_name), "DIMM%d", dimm_index);
    t->device_locator = smbios_add_string(&str_ptr, dimm_name);
    str_count++;
    t->bank_locator = smbios_add_string(&str_ptr, "Bank0");
    str_count++;
    t->manufacturer = smbios_add_string(&str_ptr, SMBIOS_MANUFACTURER);
    str_count++;
    
    t->physical_array_handle = sb->phys_mem_handle;
    t->error_handle = 0xFFFF;
    t->total_width = 64;
    t->data_width = 64;
    
    if (dimm_size >= 32ULL * 1024 * 1024 * 1024) {
        t->size = 0x7FFF;  /* Use extended size */
        t->extended_size = dimm_size / (1024 * 1024);  /* In MB */
    } else {
        t->size = dimm_size / (1024 * 1024);  /* In MB */
    }
    
    t->form_factor = MEM_FORM_DIMM;
    t->memory_type = MEM_TYPE_DDR4;
    t->type_detail = 0x0080;  /* Synchronous */
    t->speed = sb->mem_speed_mhz;
    t->configured_speed = sb->mem_speed_mhz;
    
    smbios_end_strings(&str_ptr, str_count);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 19: Memory Array Mapped Address
 */
static void smbios_build_type19(smbios_builder_t *sb)
{
    smbios_type19_t *t = (smbios_type19_t *)sb->table_ptr;
    uint8_t *str_ptr;
    size_t struct_size;
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_MEM_MAPPED;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    if (sb->ram_size > 0xFFFFFFFFULL * 1024) {
        t->starting_address = 0xFFFFFFFF;
        t->ending_address = 0xFFFFFFFF;
        t->extended_starting = 0;
        t->extended_ending = sb->ram_size - 1;
    } else {
        t->starting_address = 0;
        t->ending_address = (sb->ram_size / 1024) - 1;
    }
    
    t->array_handle = sb->phys_mem_handle;
    t->partition_width = sb->num_dimms;
    
    str_ptr = (uint8_t *)(t + 1);
    smbios_end_strings(&str_ptr, 0);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 32: System Boot Information
 */
static void smbios_build_type32(smbios_builder_t *sb)
{
    smbios_type32_t *t = (smbios_type32_t *)sb->table_ptr;
    uint8_t *str_ptr;
    size_t struct_size;
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_BOOT;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    t->boot_status = 0;  /* No errors detected */
    
    str_ptr = (uint8_t *)(t + 1);
    smbios_end_strings(&str_ptr, 0);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/**
 * Build Type 127: End of Table
 */
static void smbios_build_type127(smbios_builder_t *sb)
{
    smbios_type127_t *t = (smbios_type127_t *)sb->table_ptr;
    uint8_t *str_ptr;
    size_t struct_size;
    
    memset(t, 0, sizeof(*t));
    t->header.type = SMBIOS_TYPE_END;
    t->header.length = sizeof(*t);
    t->header.handle = sb->next_handle++;
    
    str_ptr = (uint8_t *)(t + 1);
    smbios_end_strings(&str_ptr, 0);
    
    struct_size = str_ptr - sb->table_ptr;
    if (struct_size > sb->max_struct_size) {
        sb->max_struct_size = struct_size;
    }
    sb->table_ptr = str_ptr;
    sb->table_count++;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create SMBIOS builder
 */
smbios_builder_t *smbios_builder_create(void *buffer, size_t buffer_size)
{
    smbios_builder_t *sb;
    
    sb = kzalloc(sizeof(smbios_builder_t), GFP_KERNEL);
    if (!sb) {
        return NULL;
    }
    
    sb->buffer = buffer;
    sb->buffer_size = buffer_size;
    
    /* Reserve space for entry point */
    sb->table_ptr = buffer + sizeof(smbios_30_entry_t);
    
    /* Defaults */
    sb->num_cpus = 1;
    sb->cores_per_cpu = 1;
    sb->threads_per_core = 1;
    sb->ram_size = 128 * 1024 * 1024;
    sb->num_dimms = 1;
    sb->cpu_speed_mhz = 2000;
    sb->mem_speed_mhz = 2400;
    
    /* Generate random UUID */
    for (int i = 0; i < 16; i++) {
        sb->uuid[i] = (uint8_t)(i * 17 + 0x42);
    }
    
    return sb;
}

/**
 * Destroy SMBIOS builder
 */
void smbios_builder_destroy(smbios_builder_t *sb)
{
    kfree(sb);
}

/**
 * Set VM configuration
 */
void smbios_builder_set_config(smbios_builder_t *sb, int num_cpus,
                               int cores_per_cpu, int threads_per_core,
                               uint64_t ram_size, int num_dimms)
{
    sb->num_cpus = num_cpus;
    sb->cores_per_cpu = cores_per_cpu;
    sb->threads_per_core = threads_per_core;
    sb->ram_size = ram_size;
    sb->num_dimms = num_dimms > 0 ? num_dimms : 1;
}

/**
 * Set custom strings
 */
void smbios_builder_set_strings(smbios_builder_t *sb, const char *vendor,
                                const char *product, const char *version,
                                const char *serial)
{
    sb->vendor = vendor;
    sb->product = product;
    sb->version = version;
    sb->serial = serial;
}

/**
 * Build all SMBIOS tables
 */
int smbios_builder_build(smbios_builder_t *sb)
{
    smbios_30_entry_t *entry = (smbios_30_entry_t *)sb->buffer;
    uint8_t checksum;
    size_t table_size;
    uint64_t dimm_size;
    int i;
    
    pr_info("smbios: Building tables for %d CPUs, %lu MB RAM\n",
            sb->num_cpus, sb->ram_size / (1024 * 1024));
    
    /* Build chassis first (needed by baseboard) */
    smbios_build_type3(sb);
    
    /* Build main tables */
    smbios_build_type0(sb);
    smbios_build_type1(sb);
    smbios_build_type2(sb);
    
    /* Processors */
    for (i = 0; i < sb->num_cpus; i++) {
        smbios_build_type4(sb, i);
    }
    
    /* Memory */
    smbios_build_type16(sb);
    
    dimm_size = sb->ram_size / sb->num_dimms;
    for (i = 0; i < sb->num_dimms; i++) {
        smbios_build_type17(sb, i, dimm_size);
    }
    
    smbios_build_type19(sb);
    
    /* Boot info and end */
    smbios_build_type32(sb);
    smbios_build_type127(sb);
    
    /* Calculate table size */
    table_size = sb->table_ptr - (sb->buffer + sizeof(smbios_30_entry_t));
    
    /* Build entry point */
    memset(entry, 0, sizeof(*entry));
    memcpy(entry->anchor, SMBIOS_ANCHOR_30, 5);
    entry->length = sizeof(*entry);
    entry->major_version = SMBIOS_VERSION_MAJOR;
    entry->minor_version = SMBIOS_VERSION_MINOR;
    entry->docrev = 0;
    entry->revision = 1;
    entry->table_max_size = table_size;
    entry->table_address = (uint64_t)(uintptr_t)(sb->buffer + sizeof(*entry));
    
    /* Calculate checksum */
    entry->checksum = 0;
    checksum = 0;
    for (i = 0; (size_t)i < sizeof(*entry); i++) {
        checksum += ((uint8_t *)entry)[i];
    }
    entry->checksum = -checksum;
    
    pr_info("smbios: Built %d tables, %zu bytes\n", sb->table_count, 
            sizeof(*entry) + table_size);
    
    return 0;
}

/**
 * Get total size
 */
size_t smbios_builder_get_size(smbios_builder_t *sb)
{
    return sb->table_ptr - sb->buffer;
}
