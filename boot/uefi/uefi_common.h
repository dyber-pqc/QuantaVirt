/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Common Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Common definitions, constants, and utilities used across UEFI bootloader
 * components. This header provides a consistent interface for all UEFI
 * boot modules.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_UEFI_COMMON_H
#define QUANTAVIRT_UEFI_COMMON_H

#include <efi.h>
#include <efilib.h>

/* ============================================================================
 * Version Information
 * ============================================================================
 */

#define QUANTAVIRT_BOOT_VERSION_MAJOR   1
#define QUANTAVIRT_BOOT_VERSION_MINOR   0
#define QUANTAVIRT_BOOT_VERSION_PATCH   0
#define QUANTAVIRT_BOOT_VERSION_STRING  L"1.0.0"

/* ============================================================================
 * Global EFI Variables (defined in main.c)
 * ============================================================================
 */

extern EFI_HANDLE           gImageHandle;
extern EFI_SYSTEM_TABLE     *gSystemTable;
extern EFI_BOOT_SERVICES    *gBootServices;
extern EFI_RUNTIME_SERVICES *gRuntimeServices;

/* ============================================================================
 * Common GUIDs
 * ============================================================================
 */

/* Standard protocol GUIDs */
extern EFI_GUID gEfiLoadedImageProtocolGuid;
extern EFI_GUID gEfiDevicePathProtocolGuid;
extern EFI_GUID gEfiSimpleFileSystemProtocolGuid;
extern EFI_GUID gEfiGraphicsOutputProtocolGuid;
extern EFI_GUID gEfiFileInfoGuid;

/* QuantaVirt specific GUIDs */
#define QUANTAVIRT_BOOT_INFO_GUID \
    { 0x51565254, 0x424F, 0x4F54, { 0x49, 0x4E, 0x46, 0x4F, 0x47, 0x55, 0x49, 0x44 } }

#define QUANTAVIRT_PQC_SIGNATURE_GUID \
    { 0x51565254, 0x5051, 0x4353, { 0x49, 0x47, 0x4E, 0x41, 0x54, 0x55, 0x52, 0x45 } }

/* ============================================================================
 * Memory Constants
 * ============================================================================
 */

#define SIZE_1KB                        0x00000400ULL
#define SIZE_4KB                        0x00001000ULL
#define SIZE_64KB                       0x00010000ULL
#define SIZE_1MB                        0x00100000ULL
#define SIZE_2MB                        0x00200000ULL
#define SIZE_4MB                        0x00400000ULL
#define SIZE_16MB                       0x01000000ULL
#define SIZE_64MB                       0x04000000ULL
#define SIZE_128MB                      0x08000000ULL
#define SIZE_256MB                      0x10000000ULL
#define SIZE_512MB                      0x20000000ULL
#define SIZE_1GB                        0x40000000ULL
#define SIZE_2GB                        0x80000000ULL
#define SIZE_4GB                        0x100000000ULL

/* Alignment macros */
#define ALIGN_UP(x, align)              (((x) + ((align) - 1)) & ~((align) - 1))
#define ALIGN_DOWN(x, align)            ((x) & ~((align) - 1))
#define IS_ALIGNED(x, align)            (((x) & ((align) - 1)) == 0)

/* Page sizes */
#define PAGE_SIZE_4KB                   SIZE_4KB
#define PAGE_SIZE_2MB                   SIZE_2MB
#define PAGE_SIZE_1GB                   SIZE_1GB

/* ============================================================================
 * Hypervisor Load Addresses
 * ============================================================================
 */

/* Where to load the hypervisor kernel */
#define QUANTAVIRT_LOAD_ADDRESS         0x100000ULL     /* 1MB */
#define QUANTAVIRT_STACK_ADDRESS        0x90000ULL      /* 576KB (grows down) */
#define QUANTAVIRT_STACK_SIZE           SIZE_64KB

/* Page table location */
#define QUANTAVIRT_PAGE_TABLE_BASE      0x1000ULL       /* 4KB */
#define QUANTAVIRT_PAGE_TABLE_SIZE      (4 * SIZE_4KB)  /* 16KB for tables */

/* ============================================================================
 * Boot Protocol Magic Numbers
 * ============================================================================
 */

#define QUANTAVIRT_BOOT_MAGIC           0x51564254      /* "QVBT" */
#define QUANTAVIRT_KERNEL_MAGIC         0x514B524E      /* "QKRN" */

/* ============================================================================
 * Error Handling Macros
 * ============================================================================
 */

/* Check EFI status and return on error */
#define EFI_CHECK(status, msg) \
    do { \
        if (EFI_ERROR(status)) { \
            Print(L"ERROR: " msg L" (Status: 0x%lx)\r\n", status); \
            return status; \
        } \
    } while (0)

/* Check EFI status and goto label on error */
#define EFI_CHECK_GOTO(status, label, msg) \
    do { \
        if (EFI_ERROR(status)) { \
            Print(L"ERROR: " msg L" (Status: 0x%lx)\r\n", status); \
            goto label; \
        } \
    } while (0)

/* Assert with message */
#define EFI_ASSERT(condition, msg) \
    do { \
        if (!(condition)) { \
            Print(L"ASSERT FAILED: " msg L"\r\n"); \
            while(1) { __asm__ volatile ("hlt"); } \
        } \
    } while (0)

/* ============================================================================
 * Logging Macros
 * ============================================================================
 */

/* Log levels */
#define LOG_LEVEL_DEBUG     0
#define LOG_LEVEL_INFO      1
#define LOG_LEVEL_WARNING   2
#define LOG_LEVEL_ERROR     3

/* Current log level (can be changed at compile time) */
#ifndef CURRENT_LOG_LEVEL
#define CURRENT_LOG_LEVEL   LOG_LEVEL_INFO
#endif

/* Logging macros */
#define LOG_DEBUG(fmt, ...) \
    do { if (CURRENT_LOG_LEVEL <= LOG_LEVEL_DEBUG) \
        Print(L"[DEBUG] " fmt L"\r\n", ##__VA_ARGS__); } while (0)

#define LOG_INFO(fmt, ...) \
    do { if (CURRENT_LOG_LEVEL <= LOG_LEVEL_INFO) \
        Print(L"[INFO ] " fmt L"\r\n", ##__VA_ARGS__); } while (0)

#define LOG_WARN(fmt, ...) \
    do { if (CURRENT_LOG_LEVEL <= LOG_LEVEL_WARNING) \
        Print(L"[WARN ] " fmt L"\r\n", ##__VA_ARGS__); } while (0)

#define LOG_ERROR(fmt, ...) \
    do { if (CURRENT_LOG_LEVEL <= LOG_LEVEL_ERROR) \
        Print(L"[ERROR] " fmt L"\r\n", ##__VA_ARGS__); } while (0)

/* ============================================================================
 * Boot Information Structure
 * ============================================================================
 *
 * This structure is passed from the UEFI bootloader to the hypervisor kernel.
 * It contains all the information the kernel needs about the boot environment.
 */

/* QUAC100 detection flags */
#define QUAC100_FLAG_DETECTED       (1 << 0)
#define QUAC100_FLAG_MLKEM_SUPPORT  (1 << 1)
#define QUAC100_FLAG_MLDSA_SUPPORT  (1 << 2)
#define QUAC100_FLAG_QRNG_SUPPORT   (1 << 3)
#define QUAC100_FLAG_KEYSTORE       (1 << 4)

/* Boot information structure version */
#define BOOT_INFO_VERSION           1

/* Boot protocol type */
typedef enum {
    BOOT_PROTOCOL_UNKNOWN = 0,
    BOOT_PROTOCOL_BIOS,
    BOOT_PROTOCOL_UEFI,
    BOOT_PROTOCOL_MULTIBOOT2,
} BOOT_PROTOCOL;

/* Framebuffer type */
typedef enum {
    FB_TYPE_NONE = 0,
    FB_TYPE_TEXT,
    FB_TYPE_RGB,
    FB_TYPE_INDEXED,
} FRAMEBUFFER_TYPE;

/* Memory region type */
typedef enum {
    MEMTYPE_USABLE = 0,
    MEMTYPE_RESERVED,
    MEMTYPE_ACPI_RECLAIM,
    MEMTYPE_ACPI_NVS,
    MEMTYPE_BAD,
    MEMTYPE_UEFI_RUNTIME,
    MEMTYPE_HYPERVISOR,
    MEMTYPE_PAGE_TABLES,
} MEMORY_REGION_TYPE;

/* Memory region descriptor */
typedef struct {
    UINT64              PhysicalStart;
    UINT64              NumberOfPages;
    UINT32              Type;
    UINT32              Attributes;
} BOOT_MEMORY_REGION;

/* Framebuffer information */
typedef struct {
    UINT64              FramebufferBase;
    UINT32              Width;
    UINT32              Height;
    UINT32              Pitch;
    UINT8               BitsPerPixel;
    UINT8               Type;
    UINT8               RedMaskSize;
    UINT8               RedMaskShift;
    UINT8               GreenMaskSize;
    UINT8               GreenMaskShift;
    UINT8               BlueMaskSize;
    UINT8               BlueMaskShift;
    UINT8               Reserved[2];
} BOOT_FRAMEBUFFER_INFO;

/* QUAC100 information (optional PQC accelerator) */
typedef struct {
    UINT32              Flags;          /* QUAC100_FLAG_* */
    UINT8               BusNumber;
    UINT8               DeviceNumber;
    UINT8               FunctionNumber;
    UINT8               Reserved;
    UINT64              MmioBase;
    UINT64              MmioSize;
} BOOT_QUAC100_INFO;

/* Main boot information structure */
typedef struct {
    /* Header */
    UINT32              Magic;          /* QUANTAVIRT_BOOT_MAGIC */
    UINT32              Version;        /* BOOT_INFO_VERSION */
    UINT32              Size;           /* sizeof(QUANTAVIRT_BOOT_INFO) */
    UINT32              Protocol;       /* BOOT_PROTOCOL */
    
    /* Command line */
    CHAR8               CommandLine[512];
    
    /* Memory information */
    UINT64              TotalMemory;
    UINT64              UsableMemory;
    UINT64              MemoryMapAddress;
    UINT32              MemoryMapEntries;
    UINT32              MemoryMapEntrySize;
    
    /* Framebuffer */
    BOOT_FRAMEBUFFER_INFO Framebuffer;
    
    /* ACPI */
    UINT64              AcpiRsdpAddress;
    UINT32              AcpiVersion;    /* 1 or 2 */
    UINT32              Reserved1;
    
    /* SMBIOS */
    UINT64              SmbiosAddress;
    UINT32              SmbiosVersion;
    UINT32              Reserved2;
    
    /* Hypervisor load info */
    UINT64              HypervisorLoadAddress;
    UINT64              HypervisorSize;
    UINT64              HypervisorEntryPoint;
    
    /* Page tables */
    UINT64              Pml4Address;
    UINT64              PageTableEnd;
    
    /* Stack */
    UINT64              StackTop;
    UINT64              StackSize;
    
    /* UEFI-specific */
    UINT64              EfiSystemTable;
    UINT64              EfiMemoryMap;
    UINT32              EfiMemoryMapSize;
    UINT32              EfiDescriptorSize;
    UINT32              EfiDescriptorVersion;
    UINT32              Reserved3;
    
    /* QUAC100 PQC accelerator (optional) */
    BOOT_QUAC100_INFO   Quac100;
    
    /* Boot flags */
    UINT32              Flags;
    #define BOOT_FLAG_SECURE_BOOT       (1 << 0)
    #define BOOT_FLAG_UEFI_RUNTIME      (1 << 1)
    #define BOOT_FLAG_QUAC100_PRESENT   (1 << 2)
    #define BOOT_FLAG_GRAPHICS_CONSOLE  (1 << 3)
    #define BOOT_FLAG_SERIAL_CONSOLE    (1 << 4)
    
    UINT32              Reserved4[3];
} QUANTAVIRT_BOOT_INFO;

/* ============================================================================
 * Utility Functions
 * ============================================================================
 */

/**
 * Print hexdump of memory region
 */
static inline VOID
HexDump(VOID *Data, UINTN Size) {
    UINT8 *bytes = (UINT8 *)Data;
    for (UINTN i = 0; i < Size; i += 16) {
        Print(L"%08lx: ", i);
        for (UINTN j = 0; j < 16 && (i + j) < Size; j++) {
            Print(L"%02x ", bytes[i + j]);
        }
        Print(L"\r\n");
    }
}

/**
 * Wait for key press
 */
static inline VOID
WaitForKey(VOID) {
    EFI_INPUT_KEY Key;
    UINTN Index;
    
    Print(L"\r\nPress any key to continue...\r\n");
    gBootServices->WaitForEvent(1, &gSystemTable->ConIn->WaitForKey, &Index);
    gSystemTable->ConIn->ReadKeyStroke(gSystemTable->ConIn, &Key);
}

/**
 * Halt the system
 */
static inline VOID
Halt(VOID) {
    Print(L"\r\nSystem halted.\r\n");
    while (1) {
        __asm__ volatile ("cli; hlt");
    }
}

/**
 * Convert ASCII string to Unicode
 */
static inline VOID
AsciiToUnicode(CHAR8 *Ascii, CHAR16 *Unicode, UINTN MaxLen) {
    UINTN i;
    for (i = 0; i < MaxLen - 1 && Ascii[i]; i++) {
        Unicode[i] = (CHAR16)Ascii[i];
    }
    Unicode[i] = L'\0';
}

/**
 * Convert Unicode string to ASCII
 */
static inline VOID
UnicodeToAscii(CHAR16 *Unicode, CHAR8 *Ascii, UINTN MaxLen) {
    UINTN i;
    for (i = 0; i < MaxLen - 1 && Unicode[i]; i++) {
        Ascii[i] = (CHAR8)(Unicode[i] & 0xFF);
    }
    Ascii[i] = '\0';
}

/**
 * Simple string comparison for ASCII strings
 */
static inline INTN
AsciiStrCmp(CHAR8 *Str1, CHAR8 *Str2) {
    while (*Str1 && *Str2 && *Str1 == *Str2) {
        Str1++;
        Str2++;
    }
    return *Str1 - *Str2;
}

/**
 * Get string length for ASCII strings
 */
static inline UINTN
AsciiStrLen(CHAR8 *Str) {
    UINTN Len = 0;
    while (*Str++) {
        Len++;
    }
    return Len;
}

#endif /* QUANTAVIRT_UEFI_COMMON_H */
