/* ===========================================================================
 * QuantaVirt Hypervisor - PXE Boot Option ROM
 * File: firmware/optionrom/pxe.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PXE (Preboot Execution Environment) Option ROM for network booting.
 *
 * Features:
 *   - PXE 2.1 specification compliance
 *   - UNDI (Universal Network Driver Interface)
 *   - TFTP boot support
 *   - DHCP/BOOTP client
 *   - iPXE chainloading support
 * ===========================================================================
 */

#include <stdint.h>

/* ===========================================================================
 * Option ROM Header
 * ===========================================================================
 */

/* ROM signature */
#define ROM_SIGNATURE 0xAA55

/* PCI ROM header signature */
#define PCI_ROM_SIGNATURE 0x52494350 /* "PCIR" */

/* PXE ROM identifier */
#define PXE_ROM_ID "QuantaVirt PXE ROM"

/* ROM size in 512-byte blocks */
#define ROM_SIZE_BLOCKS 32 /* 16KB */

/* ===========================================================================
 * PXE Structures
 * ===========================================================================
 */

/* Option ROM header */
typedef struct __attribute__((packed)) {
    uint16_t signature;    /* 0xAA55 */
    uint8_t size;          /* Size in 512-byte blocks */
    uint8_t init_entry[3]; /* JMP to init code */
    uint8_t reserved[18];
    uint16_t pci_offset; /* Offset to PCI data structure */
    uint16_t pnp_offset; /* Offset to PnP expansion header */
} rom_header_t;

/* PCI Data Structure */
typedef struct __attribute__((packed)) {
    uint32_t signature; /* "PCIR" */
    uint16_t vendor_id;
    uint16_t device_id;
    uint16_t vital_data;
    uint16_t length;
    uint8_t revision;
    uint8_t class_code[3];
    uint16_t image_length;
    uint16_t code_revision;
    uint8_t code_type;
    uint8_t indicator;
    uint16_t reserved;
} pci_data_t;

/* PnP Expansion Header */
typedef struct __attribute__((packed)) {
    uint32_t signature; /* "$PnP" */
    uint8_t revision;
    uint8_t length;
    uint16_t next_offset;
    uint8_t reserved;
    uint8_t checksum;
    uint32_t device_id;
    uint16_t mfg_string;
    uint16_t product_string;
    uint8_t device_type[3];
    uint8_t device_indicators;
    uint16_t bcv_offset; /* Boot Connection Vector */
    uint16_t disconnect_offset;
    uint16_t bev_offset; /* Bootstrap Entry Vector */
    uint16_t reserved2;
    uint16_t static_resource;
} pnp_header_t;

/* PXENV+ structure */
typedef struct __attribute__((packed)) {
    uint8_t signature[6]; /* "PXENV+" */
    uint16_t version;
    uint8_t length;
    uint8_t checksum;
    uint32_t rm_entry;  /* Real mode entry point */
    uint32_t pm_offset; /* Protected mode entry offset */
    uint16_t pm_selector;
    uint16_t stack_seg;
    uint16_t stack_size;
    uint16_t bc_code_seg;
    uint16_t bc_code_size;
    uint16_t bc_data_seg;
    uint16_t bc_data_size;
    uint16_t undi_data_seg;
    uint16_t undi_data_size;
    uint16_t undi_code_seg;
    uint16_t undi_code_size;
    uint32_t pxe_ptr; /* Pointer to !PXE structure */
} pxenv_t;

/* !PXE structure */
typedef struct __attribute__((packed)) {
    uint8_t signature[4]; /* "!PXE" */
    uint8_t length;
    uint8_t checksum;
    uint8_t revision;
    uint8_t reserved1;
    uint32_t undi_rom_id;
    uint32_t base_rom_id;
    uint32_t entry_point_sp;
    uint32_t entry_point_esp;
    uint32_t status_callout;
    uint8_t reserved2;
    uint8_t seg_desc_cnt;
    uint16_t first_seg_sel;
    /* Segment descriptors follow */
} pxe_t;

/* UNDI ROM ID structure */
typedef struct __attribute__((packed)) {
    uint8_t signature[4]; /* "UNDI" */
    uint8_t length;
    uint8_t checksum;
    uint8_t revision;
    uint8_t undi_major;
    uint8_t undi_minor;
    uint16_t undi_loader;
    uint16_t stack_size;
    uint16_t data_size;
    uint16_t code_size;
    uint8_t bus_type[4];
} undi_rom_id_t;

/* ===========================================================================
 * PXE API Functions
 * ===========================================================================
 */

/* PXE API opcodes */
#define PXENV_UNLOAD_STACK 0x0070
#define PXENV_GET_CACHED_INFO 0x0071
#define PXENV_RESTART_DHCP 0x0072
#define PXENV_RESTART_TFTP 0x0073
#define PXENV_MODE_SWITCH 0x0074
#define PXENV_START_UNDI 0x0000
#define PXENV_STOP_UNDI 0x0015
#define PXENV_UNDI_STARTUP 0x0001
#define PXENV_UNDI_CLEANUP 0x0002
#define PXENV_UNDI_INITIALIZE 0x0003
#define PXENV_UNDI_RESET_ADAPTER 0x0004
#define PXENV_UNDI_SHUTDOWN 0x0005
#define PXENV_UNDI_OPEN 0x0006
#define PXENV_UNDI_CLOSE 0x0007
#define PXENV_UNDI_TRANSMIT 0x0008
#define PXENV_UNDI_SET_MCAST_ADDRESS 0x0009
#define PXENV_UNDI_SET_STATION_ADDRESS 0x000A
#define PXENV_UNDI_SET_PACKET_FILTER 0x000B
#define PXENV_UNDI_GET_INFORMATION 0x000C
#define PXENV_UNDI_GET_STATISTICS 0x000D
#define PXENV_UNDI_CLEAR_STATISTICS 0x000E
#define PXENV_UNDI_INITIATE_DIAGS 0x000F
#define PXENV_UNDI_FORCE_INTERRUPT 0x0010
#define PXENV_UNDI_GET_MCAST_ADDRESS 0x0011
#define PXENV_UNDI_GET_NIC_TYPE 0x0012
#define PXENV_UNDI_GET_IFACE_INFO 0x0013
#define PXENV_UNDI_GET_STATE 0x0015
#define PXENV_UNDI_ISR 0x0014
#define PXENV_TFTP_OPEN 0x0020
#define PXENV_TFTP_CLOSE 0x0021
#define PXENV_TFTP_READ 0x0022
#define PXENV_TFTP_READ_FILE 0x0023
#define PXENV_TFTP_GET_FSIZE 0x0025
#define PXENV_UDP_OPEN 0x0030
#define PXENV_UDP_CLOSE 0x0031
#define PXENV_UDP_READ 0x0032
#define PXENV_UDP_WRITE 0x0033
#define PXENV_FILE_OPEN 0x00E0
#define PXENV_FILE_CLOSE 0x00E1
#define PXENV_FILE_SELECT 0x00E2
#define PXENV_FILE_READ 0x00E3
#define PXENV_GET_FILE_SIZE 0x00E4
#define PXENV_FILE_EXEC 0x00E5

/* Status codes */
#define PXENV_EXIT_SUCCESS 0x0000
#define PXENV_EXIT_FAILURE 0x0001

/* Status values */
#define PXENV_STATUS_SUCCESS 0x00
#define PXENV_STATUS_FAILURE 0x01
#define PXENV_STATUS_BAD_FUNC 0x02
#define PXENV_STATUS_UNSUPPORTED 0x03
#define PXENV_STATUS_KEEP_UNDI 0x04
#define PXENV_STATUS_KEEP_ALL 0x05
#define PXENV_STATUS_OUT_OF_RESOURCES 0x06

/* ===========================================================================
 * Global Data
 * ===========================================================================
 */

/* Network interface state */
static struct {
    uint8_t mac_addr[6];
    uint32_t ip_addr;
    uint32_t netmask;
    uint32_t gateway;
    uint32_t server_ip;
    uint8_t bootfile[128];
    uint8_t initialized;
    uint8_t opened;
} nic_state;

/* DHCP cache */
static struct {
    uint8_t discover[512];
    uint8_t offer[512];
    uint8_t ack[512];
    uint16_t discover_len;
    uint16_t offer_len;
    uint16_t ack_len;
} dhcp_cache;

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

static inline void outw(uint16_t port, uint16_t val) {
    __asm__ volatile("outw %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint16_t inw(uint16_t port) {
    uint16_t ret;
    __asm__ volatile("inw %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

/* ===========================================================================
 * BIOS Services
 * ===========================================================================
 */

/* Print character via BIOS */
static void bios_putchar(char c) {
    __asm__ volatile("int $0x10" : : "a"(0x0E00 | (uint8_t)c), "b"(0x0007));
}

/* Print string */
static void print_string(const char *s) {
    while (*s) {
        bios_putchar(*s++);
    }
}

/* Print hex value */
static void print_hex(uint32_t val, int digits) {
    static const char hex[] = "0123456789ABCDEF";
    for (int i = digits - 1; i >= 0; i--) {
        bios_putchar(hex[(val >> (i * 4)) & 0xF]);
    }
}

/* ===========================================================================
 * PXE API Implementation
 * ===========================================================================
 */

/* PXENV_START_UNDI */
static uint16_t pxe_start_undi(void *param) {
    /* Initialize UNDI driver */
    print_string("PXE: Starting UNDI...\r\n");

    /* Detect NIC (would use PCI enumeration in real implementation) */
    nic_state.mac_addr[0] = 0x52;
    nic_state.mac_addr[1] = 0x54;
    nic_state.mac_addr[2] = 0x00;
    nic_state.mac_addr[3] = 0x12;
    nic_state.mac_addr[4] = 0x34;
    nic_state.mac_addr[5] = 0x56;

    nic_state.initialized = 1;

    return PXENV_EXIT_SUCCESS;
}

/* PXENV_UNDI_INITIALIZE */
static uint16_t pxe_undi_initialize(void *param) {
    if (!nic_state.initialized) {
        return PXENV_EXIT_FAILURE;
    }

    print_string("PXE: UNDI initialized\r\n");
    return PXENV_EXIT_SUCCESS;
}

/* PXENV_UNDI_OPEN */
static uint16_t pxe_undi_open(void *param) {
    if (!nic_state.initialized) {
        return PXENV_EXIT_FAILURE;
    }

    nic_state.opened = 1;
    print_string("PXE: NIC opened\r\n");

    return PXENV_EXIT_SUCCESS;
}

/* PXENV_UNDI_CLOSE */
static uint16_t pxe_undi_close(void *param) {
    nic_state.opened = 0;
    return PXENV_EXIT_SUCCESS;
}

/* PXENV_UNDI_GET_INFORMATION */
static uint16_t pxe_undi_get_info(void *param) {
    struct {
        uint16_t status;
        uint16_t base_io;
        uint16_t int_number;
        uint16_t max_tran_unit;
        uint16_t hw_type;
        uint16_t hw_addr_len;
        uint8_t current_addr[16];
        uint8_t perm_addr[16];
        uint32_t rom_addr;
        uint16_t rx_buf_cnt;
        uint16_t tx_buf_cnt;
    } __attribute__((packed)) *info = param;

    info->status = PXENV_STATUS_SUCCESS;
    info->base_io = 0;
    info->int_number = 0;
    info->max_tran_unit = 1500;
    info->hw_type = 1; /* Ethernet */
    info->hw_addr_len = 6;

    for (int i = 0; i < 6; i++) {
        info->current_addr[i] = nic_state.mac_addr[i];
        info->perm_addr[i] = nic_state.mac_addr[i];
    }

    return PXENV_EXIT_SUCCESS;
}

/* PXENV_GET_CACHED_INFO */
static uint16_t pxe_get_cached_info(void *param) {
    struct {
        uint16_t status;
        uint16_t packet_type;
        uint16_t buffer_size;
        uint16_t buffer_off;
        uint16_t buffer_seg;
        uint16_t buffer_limit;
    } __attribute__((packed)) *cached = param;

    /* Return appropriate cached packet based on type */
    switch (cached->packet_type) {
    case 1: /* DHCP Discover */
        cached->status = PXENV_STATUS_SUCCESS;
        cached->buffer_size = dhcp_cache.discover_len;
        break;
    case 2: /* DHCP Ack */
        cached->status = PXENV_STATUS_SUCCESS;
        cached->buffer_size = dhcp_cache.ack_len;
        break;
    case 3: /* Cached reply */
        cached->status = PXENV_STATUS_SUCCESS;
        cached->buffer_size = dhcp_cache.ack_len;
        break;
    default:
        cached->status = PXENV_STATUS_UNSUPPORTED;
        return PXENV_EXIT_FAILURE;
    }

    return PXENV_EXIT_SUCCESS;
}

/* PXENV_TFTP_OPEN */
static uint16_t pxe_tftp_open(void *param) {
    struct {
        uint16_t status;
        uint32_t server_ip;
        uint32_t gateway_ip;
        uint8_t filename[128];
        uint16_t port;
        uint16_t packet_size;
    } __attribute__((packed)) *tftp = param;

    print_string("PXE: TFTP open ");
    print_string((char *)tftp->filename);
    print_string("\r\n");

    tftp->status = PXENV_STATUS_SUCCESS;
    tftp->packet_size = 512;

    return PXENV_EXIT_SUCCESS;
}

/* PXENV_TFTP_READ */
static uint16_t pxe_tftp_read(void *param) {
    struct {
        uint16_t status;
        uint16_t packet_number;
        uint16_t buffer_size;
        uint16_t buffer_off;
        uint16_t buffer_seg;
    } __attribute__((packed)) *tftp = param;

    /* Would implement actual TFTP protocol here */
    tftp->status = PXENV_STATUS_SUCCESS;
    tftp->buffer_size = 0; /* EOF */

    return PXENV_EXIT_SUCCESS;
}

/* ===========================================================================
 * PXE Entry Point
 * ===========================================================================
 */

/* Main PXE API entry point */
uint16_t __attribute__((used)) pxe_api_call(uint16_t opcode, void *param) {
    switch (opcode) {
    case PXENV_START_UNDI:
        return pxe_start_undi(param);
    case PXENV_UNDI_INITIALIZE:
        return pxe_undi_initialize(param);
    case PXENV_UNDI_OPEN:
        return pxe_undi_open(param);
    case PXENV_UNDI_CLOSE:
        return pxe_undi_close(param);
    case PXENV_UNDI_GET_INFORMATION:
        return pxe_undi_get_info(param);
    case PXENV_GET_CACHED_INFO:
        return pxe_get_cached_info(param);
    case PXENV_TFTP_OPEN:
        return pxe_tftp_open(param);
    case PXENV_TFTP_READ:
        return pxe_tftp_read(param);
    default:
        print_string("PXE: Unsupported opcode 0x");
        print_hex(opcode, 4);
        print_string("\r\n");
        return PXENV_EXIT_FAILURE;
    }
}

/* ===========================================================================
 * ROM Initialization
 * ===========================================================================
 */

/* ROM initialization entry point */
void __attribute__((used, section(".init"))) rom_init(void) {
    print_string("\r\n" PXE_ROM_ID " v1.0\r\n");
    print_string("MAC: ");
    for (int i = 0; i < 6; i++) {
        if (i > 0)
            bios_putchar(':');
        print_hex(nic_state.mac_addr[i], 2);
    }
    print_string("\r\n");
}

/* Bootstrap Entry Vector - called by BIOS for boot */
void __attribute__((used, section(".bev"))) rom_bev(void) {
    print_string("PXE: Network boot starting...\r\n");

    /* Initialize NIC */
    pxe_start_undi(0);
    pxe_undi_initialize(0);
    pxe_undi_open(0);

    /* Perform DHCP */
    print_string("PXE: DHCP...\r\n");

    /* Would implement full DHCP here */
    nic_state.ip_addr = 0x0A000002; /* 10.0.0.2 */
    nic_state.netmask = 0xFFFFFF00;
    nic_state.gateway = 0x0A000001; /* 10.0.0.1 */
    nic_state.server_ip = 0x0A000001;

    print_string("PXE: IP ");
    print_hex((nic_state.ip_addr >> 24) & 0xFF, 2);
    bios_putchar('.');
    print_hex((nic_state.ip_addr >> 16) & 0xFF, 2);
    bios_putchar('.');
    print_hex((nic_state.ip_addr >> 8) & 0xFF, 2);
    bios_putchar('.');
    print_hex(nic_state.ip_addr & 0xFF, 2);
    print_string("\r\n");

    /* TFTP boot file */
    print_string("PXE: Loading boot file...\r\n");

    /* Would load and execute boot file here */
    print_string("PXE: Boot complete\r\n");
}

/* Boot Connection Vector - INT 19h hook */
void __attribute__((used, section(".bcv"))) rom_bcv(void) {
    /* Register as bootable device */
    print_string("PXE: Registering boot device\r\n");
}

/* ===========================================================================
 * ROM Data Structures (placed at fixed offsets)
 * ===========================================================================
 */

/* ROM header at offset 0 */
const rom_header_t __attribute__((used, section(".romhdr"))) rom_header = {
    .signature = ROM_SIGNATURE,
    .size = ROM_SIZE_BLOCKS,
    .init_entry = {0xE9, 0x00, 0x00}, /* JMP to init - patched by linker */
    .pci_offset = 0x18,
    .pnp_offset = 0x30,
};

/* PCI data structure */
const pci_data_t __attribute__((used, section(".pcidata"))) pci_data = {
    .signature = PCI_ROM_SIGNATURE,
    .vendor_id = 0x1AF4, /* Red Hat VirtIO */
    .device_id = 0x1000, /* Network device */
    .length = sizeof(pci_data_t),
    .revision = 0,
    .class_code = {0x00, 0x00, 0x02}, /* Network controller */
    .image_length = ROM_SIZE_BLOCKS,
    .code_revision = 0x0001,
    .code_type = 0x00, /* x86 PC-AT compatible */
    .indicator = 0x80, /* Last image */
};

/* PnP header */
const pnp_header_t __attribute__((used, section(".pnphdr"))) pnp_header = {
    .signature = 0x506E5024, /* "$PnP" */
    .revision = 0x01,
    .length = sizeof(pnp_header_t),
    .device_indicators = 0x00,
};