/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Application Entry Point
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Main entry point for the UEFI bootloader. This application:
 *   1. Initializes UEFI boot services
 *   2. Verifies secure boot status and signatures (ML-DSA)
 *   3. Sets up graphics output
 *   4. Retrieves memory map
 *   5. Loads the hypervisor kernel
 *   6. Exits boot services and transfers control
 *
 * Build with EDK2 or GNU-EFI toolchain.
 * ===========================================================================
 */

#ifdef QUANTAVIRT_UEFI_BUILD

#include <efi.h>
#include <efilib.h>

#include "boot_services.h"
#include "graphics.h"
#include "memory_map.h"
#include "pqc_verify.h"
#include "secure_boot.h"
#include "uefi_common.h"

/* ============================================================================
 * Constants
 * ============================================================================
 */

#define QUANTAVIRT_VERSION_MAJOR 0
#define QUANTAVIRT_VERSION_MINOR 1
#define QUANTAVIRT_VERSION_PATCH 0

/* Kernel loading parameters */
#define KERNEL_FILENAME L"\\EFI\\quantavirt\\quantavirt.bin"
#define KERNEL_SIGNATURE_FILENAME L"\\EFI\\quantavirt\\quantavirt.sig"
#define CONFIG_FILENAME L"\\EFI\\quantavirt\\config.json"

/* Memory addresses */
#define KERNEL_LOAD_ADDRESS 0x100000       /* 1 MB */
#define KERNEL_MAX_SIZE (64 * 1024 * 1024) /* 64 MB max */
#define STACK_SIZE (64 * 1024)             /* 64 KB stack */

/* Boot info magic */
#define QUANTAVIRT_BOOT_MAGIC 0x5156425420455549ULL /* "UEFI BVQ" */

/* ============================================================================
 * Boot Information Structure (passed to kernel)
 * ============================================================================
 */

struct quantavirt_boot_info {
    uint64_t magic;   /* QUANTAVIRT_BOOT_MAGIC */
    uint32_t version; /* Boot protocol version */
    uint32_t flags;   /* Boot flags */

    /* Memory information */
    uint64_t memory_map_addr;         /* Physical address of EFI memory map */
    uint64_t memory_map_size;         /* Size of memory map */
    uint64_t memory_map_desc_size;    /* Size of each descriptor */
    uint32_t memory_map_desc_version; /* Descriptor version */
    uint32_t reserved1;

    /* Framebuffer information */
    uint64_t framebuffer_addr;       /* Framebuffer physical address */
    uint32_t framebuffer_width;      /* Width in pixels */
    uint32_t framebuffer_height;     /* Height in pixels */
    uint32_t framebuffer_pitch;      /* Bytes per scanline */
    uint32_t framebuffer_bpp;        /* Bits per pixel */
    uint32_t framebuffer_red_mask;   /* Red color mask */
    uint32_t framebuffer_green_mask; /* Green color mask */
    uint32_t framebuffer_blue_mask;  /* Blue color mask */
    uint32_t reserved2;

    /* ACPI information */
    uint64_t acpi_rsdp_addr; /* ACPI RSDP address */

    /* SMBIOS information */
    uint64_t smbios_addr; /* SMBIOS entry point */

    /* EFI Runtime Services */
    uint64_t efi_runtime_services; /* EFI Runtime Services table */
    uint64_t efi_system_table;     /* EFI System Table (for reference) */

    /* Kernel information */
    uint64_t kernel_physical_base; /* Where kernel was loaded */
    uint64_t kernel_size;          /* Size of kernel image */
    uint64_t kernel_entry_point;   /* Entry point address */

    /* Command line */
    uint64_t cmdline_addr; /* Command line string address */
    uint32_t cmdline_size; /* Command line length */
    uint32_t reserved3;

    /* Security information */
    uint32_t secure_boot_enabled; /* Secure Boot status */
    uint32_t pqc_verified;        /* PQC signature verified */

    /* Reserved for future use */
    uint64_t reserved[16];
} __attribute__((packed));

/* Boot flags */
#define BOOT_FLAG_UEFI (1 << 0)
#define BOOT_FLAG_SECURE_BOOT (1 << 1)
#define BOOT_FLAG_PQC_VERIFIED (1 << 2)
#define BOOT_FLAG_GRAPHICS_MODE (1 << 3)
#define BOOT_FLAG_ACPI_AVAILABLE (1 << 4)
#define BOOT_FLAG_SMBIOS_AVAILABLE (1 << 5)

/* ============================================================================
 * Global Variables
 * ============================================================================
 */

/* UEFI handles and protocols */
EFI_HANDLE gImageHandle;
EFI_SYSTEM_TABLE *gSystemTable;
EFI_BOOT_SERVICES *gBootServices;
EFI_RUNTIME_SERVICES *gRuntimeServices;

/* Boot information to pass to kernel */
static struct quantavirt_boot_info g_boot_info;

/* Command line buffer */
static CHAR16 g_cmdline[1024];
static char g_cmdline_ascii[1024];

/* ============================================================================
 * Utility Functions
 * ============================================================================
 */

/**
 * Print - Print formatted string to console
 */
static void Print(const CHAR16 *fmt, ...) {
    /* Use UEFI ConOut */
    gSystemTable->ConOut->OutputString(gSystemTable->ConOut, (CHAR16 *)fmt);
}

/**
 * PrintError - Print error message
 */
static void PrintError(const CHAR16 *msg, EFI_STATUS status) {
    Print(L"ERROR: %s (Status: 0x%lx)\r\n", msg, status);
}

/**
 * WaitForKey - Wait for a key press
 */
static void WaitForKey(void) {
    EFI_INPUT_KEY key;
    UINTN index;

    Print(L"Press any key to continue...\r\n");
    gBootServices->WaitForEvent(1, &gSystemTable->ConIn->WaitForKey, &index);
    gSystemTable->ConIn->ReadKeyStroke(gSystemTable->ConIn, &key);
}

/**
 * ConvertToAscii - Convert CHAR16 string to ASCII
 */
static void ConvertToAscii(const CHAR16 *src, char *dst, UINTN max_len) {
    UINTN i;
    for (i = 0; i < max_len - 1 && src[i]; i++) {
        dst[i] = (char)src[i];
    }
    dst[i] = '\0';
}

/**
 * PrintBanner - Print QuantaVirt boot banner
 */
static void PrintBanner(void) {
    /* Clear screen */
    gSystemTable->ConOut->ClearScreen(gSystemTable->ConOut);

    /* Set color: light cyan on black */
    gSystemTable->ConOut->SetAttribute(gSystemTable->ConOut,
                                       EFI_LIGHTCYAN | EFI_BACKGROUND_BLACK);

    Print(L"\r\n");
    Print(L"  ____                    _     __     ___      _   \r\n");
    Print(L" / __ \\                  | |    \\ \\   / (_)    | |  \r\n");
    Print(L"| |  | |_   _  __ _ _ __ | |_ __ \\ \\ / / _ _ __| |_ \r\n");
    Print(L"| |  | | | | |/ _` | '_ \\| __/ _` \\ V / | | '__| __|\r\n");
    Print(L"| |__| | |_| | (_| | | | | || (_| || |  | | |  | |_ \r\n");
    Print(L" \\___\\_\\\\__,_|\\__,_|_| |_|\\__\\__,_||_|  |_|_|   \\__|\r\n");
    Print(L"\r\n");

    /* Reset color */
    gSystemTable->ConOut->SetAttribute(gSystemTable->ConOut,
                                       EFI_LIGHTGRAY | EFI_BACKGROUND_BLACK);

    Print(L"  Post-Quantum Cryptographic Hypervisor\r\n");
    Print(L"  Version %d.%d.%d - UEFI Boot\r\n", QUANTAVIRT_VERSION_MAJOR,
          QUANTAVIRT_VERSION_MINOR, QUANTAVIRT_VERSION_PATCH);
    Print(L"  Copyright (c) 2024 Dyber, Inc.\r\n");
    Print(L"\r\n");
}

/* ============================================================================
 * Configuration Loading
 * ============================================================================
 */

/**
 * LoadConfiguration - Load boot configuration
 */
static EFI_STATUS LoadConfiguration(EFI_HANDLE ImageHandle) {
    EFI_STATUS status;
    EFI_LOADED_IMAGE_PROTOCOL *loaded_image;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;
    EFI_FILE_PROTOCOL *root, *config_file;
    CHAR8 config_buffer[4096];
    UINTN config_size = sizeof(config_buffer);

    /* Get loaded image protocol */
    status = gBootServices->HandleProtocol(
        ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&loaded_image);
    if (EFI_ERROR(status)) {
        Print(L"  [WARN] Could not get loaded image protocol\r\n");
        return status;
    }

    /* Get file system protocol */
    status = gBootServices->HandleProtocol(loaded_image->DeviceHandle,
                                           &gEfiSimpleFileSystemProtocolGuid,
                                           (VOID **)&fs);
    if (EFI_ERROR(status)) {
        Print(L"  [WARN] Could not get file system protocol\r\n");
        return status;
    }

    /* Open root directory */
    status = fs->OpenVolume(fs, &root);
    if (EFI_ERROR(status)) {
        return status;
    }

    /* Try to open config file */
    status =
        root->Open(root, &config_file, CONFIG_FILENAME, EFI_FILE_MODE_READ, 0);

    if (EFI_ERROR(status)) {
        Print(L"  [INFO] No configuration file found, using defaults\r\n");
        root->Close(root);
        return EFI_SUCCESS;
    }

    /* Read configuration */
    status = config_file->Read(config_file, &config_size, config_buffer);
    config_file->Close(config_file);
    root->Close(root);

    if (EFI_ERROR(status)) {
        Print(L"  [WARN] Could not read configuration file\r\n");
        return status;
    }

    config_buffer[config_size] = '\0';
    Print(L"  [OK] Configuration loaded (%d bytes)\r\n", config_size);

    /* TODO: Parse JSON configuration */
    /* For now, just use defaults */

    return EFI_SUCCESS;
}

/* ============================================================================
 * Kernel Loading
 * ============================================================================
 */

/**
 * LoadKernelImage - Load kernel from disk
 */
static EFI_STATUS LoadKernelImage(EFI_HANDLE ImageHandle, VOID **KernelBuffer,
                                  UINTN *KernelSize, UINT64 *EntryPoint) {
    EFI_STATUS status;
    EFI_LOADED_IMAGE_PROTOCOL *loaded_image;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;
    EFI_FILE_PROTOCOL *root, *kernel_file;
    EFI_FILE_INFO *file_info;
    UINTN file_info_size;
    VOID *kernel_buffer = NULL;
    UINTN kernel_size;
    EFI_PHYSICAL_ADDRESS kernel_addr;

    Print(L"Loading kernel image...\r\n");

    /* Get loaded image protocol */
    status = gBootServices->HandleProtocol(
        ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&loaded_image);
    if (EFI_ERROR(status)) {
        PrintError(L"Could not get loaded image protocol", status);
        return status;
    }

    /* Get file system protocol */
    status = gBootServices->HandleProtocol(loaded_image->DeviceHandle,
                                           &gEfiSimpleFileSystemProtocolGuid,
                                           (VOID **)&fs);
    if (EFI_ERROR(status)) {
        PrintError(L"Could not get file system protocol", status);
        return status;
    }

    /* Open root directory */
    status = fs->OpenVolume(fs, &root);
    if (EFI_ERROR(status)) {
        PrintError(L"Could not open root volume", status);
        return status;
    }

    /* Open kernel file */
    status =
        root->Open(root, &kernel_file, KERNEL_FILENAME, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(status)) {
        PrintError(L"Could not open kernel file", status);
        Print(L"  Expected path: %s\r\n", KERNEL_FILENAME);
        root->Close(root);
        return status;
    }

    /* Get file size */
    file_info_size = sizeof(EFI_FILE_INFO) + 256;
    status = gBootServices->AllocatePool(EfiLoaderData, file_info_size,
                                         (VOID **)&file_info);
    if (EFI_ERROR(status)) {
        kernel_file->Close(kernel_file);
        root->Close(root);
        return status;
    }

    status = kernel_file->GetInfo(kernel_file, &gEfiFileInfoGuid,
                                  &file_info_size, file_info);
    if (EFI_ERROR(status)) {
        PrintError(L"Could not get kernel file info", status);
        gBootServices->FreePool(file_info);
        kernel_file->Close(kernel_file);
        root->Close(root);
        return status;
    }

    kernel_size = file_info->FileSize;
    gBootServices->FreePool(file_info);

    Print(L"  Kernel file size: %lu bytes\r\n", kernel_size);

    /* Validate size */
    if (kernel_size > KERNEL_MAX_SIZE) {
        PrintError(L"Kernel file too large", EFI_BUFFER_TOO_SMALL);
        kernel_file->Close(kernel_file);
        root->Close(root);
        return EFI_BUFFER_TOO_SMALL;
    }

    /* Allocate memory for kernel at specific address */
    kernel_addr = KERNEL_LOAD_ADDRESS;
    status =
        gBootServices->AllocatePages(AllocateAddress, EfiLoaderData,
                                     (kernel_size + 4095) / 4096, &kernel_addr);

    if (EFI_ERROR(status)) {
        /* Try allocating anywhere */
        Print(L"  [WARN] Could not allocate at preferred address, trying any "
              L"location\r\n");
        status = gBootServices->AllocatePages(AllocateAnyPages, EfiLoaderData,
                                              (kernel_size + 4095) / 4096,
                                              &kernel_addr);
    }

    if (EFI_ERROR(status)) {
        PrintError(L"Could not allocate memory for kernel", status);
        kernel_file->Close(kernel_file);
        root->Close(root);
        return status;
    }

    kernel_buffer = (VOID *)kernel_addr;
    Print(L"  Kernel load address: 0x%lx\r\n", kernel_addr);

    /* Read kernel into memory */
    status = kernel_file->Read(kernel_file, &kernel_size, kernel_buffer);
    kernel_file->Close(kernel_file);
    root->Close(root);

    if (EFI_ERROR(status)) {
        PrintError(L"Could not read kernel file", status);
        gBootServices->FreePages(kernel_addr, (kernel_size + 4095) / 4096);
        return status;
    }

    /* Parse kernel header to find entry point */
    /* QuantaVirt kernel header format:
     * Offset 0:  uint32_t magic ("QVNT" = 0x544E5651)
     * Offset 4:  uint32_t version
     * Offset 8:  uint64_t entry_point (offset from base)
     * Offset 16: uint64_t bss_size
     * ...
     */
    UINT32 *header = (UINT32 *)kernel_buffer;
    if (header[0] != 0x544E5651) {
        Print(L"  [WARN] Kernel magic not found, assuming raw binary\r\n");
        *EntryPoint = kernel_addr;
    } else {
        UINT64 *entry = (UINT64 *)(header + 2);
        *EntryPoint = kernel_addr + *entry;
        Print(L"  Kernel entry point: 0x%lx\r\n", *EntryPoint);
    }

    *KernelBuffer = kernel_buffer;
    *KernelSize = kernel_size;

    Print(L"  [OK] Kernel loaded successfully\r\n");

    return EFI_SUCCESS;
}

/* ============================================================================
 * ACPI and SMBIOS Discovery
 * ============================================================================
 */

/**
 * FindAcpiTable - Find ACPI RSDP in EFI configuration tables
 */
static UINT64 FindAcpiTable(void) {
    EFI_GUID acpi20_guid = ACPI_20_TABLE_GUID;
    EFI_GUID acpi10_guid = ACPI_TABLE_GUID;
    UINTN i;

    /* First try ACPI 2.0+ */
    for (i = 0; i < gSystemTable->NumberOfTableEntries; i++) {
        if (CompareGuid(&gSystemTable->ConfigurationTable[i].VendorGuid,
                        &acpi20_guid)) {
            Print(L"  [OK] ACPI 2.0+ RSDP found at 0x%lx\r\n",
                  (UINT64)gSystemTable->ConfigurationTable[i].VendorTable);
            return (UINT64)gSystemTable->ConfigurationTable[i].VendorTable;
        }
    }

    /* Fall back to ACPI 1.0 */
    for (i = 0; i < gSystemTable->NumberOfTableEntries; i++) {
        if (CompareGuid(&gSystemTable->ConfigurationTable[i].VendorGuid,
                        &acpi10_guid)) {
            Print(L"  [OK] ACPI 1.0 RSDP found at 0x%lx\r\n",
                  (UINT64)gSystemTable->ConfigurationTable[i].VendorTable);
            return (UINT64)gSystemTable->ConfigurationTable[i].VendorTable;
        }
    }

    Print(L"  [WARN] ACPI RSDP not found\r\n");
    return 0;
}

/**
 * FindSmbiosTable - Find SMBIOS entry point
 */
static UINT64 FindSmbiosTable(void) {
    EFI_GUID smbios3_guid = SMBIOS3_TABLE_GUID;
    EFI_GUID smbios_guid = SMBIOS_TABLE_GUID;
    UINTN i;

    /* First try SMBIOS 3.0 */
    for (i = 0; i < gSystemTable->NumberOfTableEntries; i++) {
        if (CompareGuid(&gSystemTable->ConfigurationTable[i].VendorGuid,
                        &smbios3_guid)) {
            Print(L"  [OK] SMBIOS 3.0 found at 0x%lx\r\n",
                  (UINT64)gSystemTable->ConfigurationTable[i].VendorTable);
            return (UINT64)gSystemTable->ConfigurationTable[i].VendorTable;
        }
    }

    /* Fall back to SMBIOS 2.x */
    for (i = 0; i < gSystemTable->NumberOfTableEntries; i++) {
        if (CompareGuid(&gSystemTable->ConfigurationTable[i].VendorGuid,
                        &smbios_guid)) {
            Print(L"  [OK] SMBIOS 2.x found at 0x%lx\r\n",
                  (UINT64)gSystemTable->ConfigurationTable[i].VendorTable);
            return (UINT64)gSystemTable->ConfigurationTable[i].VendorTable;
        }
    }

    Print(L"  [WARN] SMBIOS not found\r\n");
    return 0;
}

/* ============================================================================
 * Boot Info Preparation
 * ============================================================================
 */

/**
 * PrepareBootInfo - Prepare boot information structure for kernel
 */
static EFI_STATUS PrepareBootInfo(VOID *KernelBuffer, UINTN KernelSize,
                                  UINT64 EntryPoint, UINTN MemMapSize,
                                  EFI_MEMORY_DESCRIPTOR *MemMap,
                                  UINTN MemMapDescSize,
                                  UINT32 MemMapDescVersion) {
    /* Initialize structure */
    gBootServices->SetMem(&g_boot_info, sizeof(g_boot_info), 0);

    g_boot_info.magic = QUANTAVIRT_BOOT_MAGIC;
    g_boot_info.version = 1;
    g_boot_info.flags = BOOT_FLAG_UEFI;

    /* Memory map */
    g_boot_info.memory_map_addr = (UINT64)MemMap;
    g_boot_info.memory_map_size = MemMapSize;
    g_boot_info.memory_map_desc_size = MemMapDescSize;
    g_boot_info.memory_map_desc_version = MemMapDescVersion;

    /* Kernel info */
    g_boot_info.kernel_physical_base = (UINT64)KernelBuffer;
    g_boot_info.kernel_size = KernelSize;
    g_boot_info.kernel_entry_point = EntryPoint;

    /* EFI services */
    g_boot_info.efi_runtime_services = (UINT64)gRuntimeServices;
    g_boot_info.efi_system_table = (UINT64)gSystemTable;

    /* ACPI */
    g_boot_info.acpi_rsdp_addr = FindAcpiTable();
    if (g_boot_info.acpi_rsdp_addr) {
        g_boot_info.flags |= BOOT_FLAG_ACPI_AVAILABLE;
    }

    /* SMBIOS */
    g_boot_info.smbios_addr = FindSmbiosTable();
    if (g_boot_info.smbios_addr) {
        g_boot_info.flags |= BOOT_FLAG_SMBIOS_AVAILABLE;
    }

    /* Command line */
    ConvertToAscii(g_cmdline, g_cmdline_ascii, sizeof(g_cmdline_ascii));
    g_boot_info.cmdline_addr = (UINT64)g_cmdline_ascii;
    g_boot_info.cmdline_size = strlen_ascii(g_cmdline_ascii);

    return EFI_SUCCESS;
}

/**
 * strlen_ascii - ASCII string length
 */
static UINTN strlen_ascii(const char *s) {
    UINTN len = 0;
    while (s[len])
        len++;
    return len;
}

/* ============================================================================
 * Main Entry Point
 * ============================================================================
 */

/**
 * efi_main - UEFI application entry point
 * @ImageHandle: Handle to this loaded image
 * @SystemTable: Pointer to EFI System Table
 *
 * Returns: EFI_STATUS
 */
EFI_STATUS
EFIAPI
efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_STATUS status;
    VOID *kernel_buffer = NULL;
    UINTN kernel_size = 0;
    UINT64 entry_point = 0;
    EFI_MEMORY_DESCRIPTOR *memory_map = NULL;
    UINTN memory_map_size = 0;
    UINTN memory_map_key = 0;
    UINTN desc_size = 0;
    UINT32 desc_version = 0;
    BOOLEAN secure_boot_enabled = FALSE;
    BOOLEAN pqc_verified = FALSE;

    /* Store global references */
    gImageHandle = ImageHandle;
    gSystemTable = SystemTable;
    gBootServices = SystemTable->BootServices;
    gRuntimeServices = SystemTable->RuntimeServices;

    /* Initialize library (if using GNU-EFI) */
    InitializeLib(ImageHandle, SystemTable);

    /* Print banner */
    PrintBanner();

    /* ========== Phase 1: Initialize Boot Services ========== */
    Print(L"[Phase 1] Initializing boot services...\r\n");

    status = InitializeBootServices(ImageHandle, SystemTable);
    if (EFI_ERROR(status)) {
        PrintError(L"Failed to initialize boot services", status);
        goto error;
    }
    Print(L"  [OK] Boot services initialized\r\n");

    /* Load configuration */
    status = LoadConfiguration(ImageHandle);
    /* Non-fatal if config not found */

    /* ========== Phase 2: Check Security Status ========== */
    Print(L"\r\n[Phase 2] Checking security status...\r\n");

    secure_boot_enabled = IsSecureBootEnabled();
    if (secure_boot_enabled) {
        Print(L"  [OK] Secure Boot is ENABLED\r\n");
        g_boot_info.secure_boot_enabled = 1;
        g_boot_info.flags |= BOOT_FLAG_SECURE_BOOT;
    } else {
        Print(L"  [WARN] Secure Boot is DISABLED\r\n");
        g_boot_info.secure_boot_enabled = 0;
    }

    /* ========== Phase 3: Setup Graphics ========== */
    Print(L"\r\n[Phase 3] Setting up graphics...\r\n");

    status = InitializeGraphics();
    if (EFI_ERROR(status)) {
        Print(L"  [WARN] Graphics initialization failed, continuing in text "
              L"mode\r\n");
    } else {
        Print(L"  [OK] Graphics initialized\r\n");
        g_boot_info.flags |= BOOT_FLAG_GRAPHICS_MODE;

        /* Get framebuffer info */
        GetFramebufferInfo(
            &g_boot_info.framebuffer_addr, &g_boot_info.framebuffer_width,
            &g_boot_info.framebuffer_height, &g_boot_info.framebuffer_pitch,
            &g_boot_info.framebuffer_bpp, &g_boot_info.framebuffer_red_mask,
            &g_boot_info.framebuffer_green_mask,
            &g_boot_info.framebuffer_blue_mask);

        Print(L"  Framebuffer: %ux%u @ 0x%lx\r\n",
              g_boot_info.framebuffer_width, g_boot_info.framebuffer_height,
              g_boot_info.framebuffer_addr);
    }

    /* ========== Phase 4: Load Kernel ========== */
    Print(L"\r\n[Phase 4] Loading kernel...\r\n");

    status = LoadKernelImage(ImageHandle, &kernel_buffer, &kernel_size,
                             &entry_point);
    if (EFI_ERROR(status)) {
        PrintError(L"Failed to load kernel", status);
        goto error;
    }

    /* ========== Phase 5: Verify PQC Signature ========== */
    Print(L"\r\n[Phase 5] Verifying PQC signature...\r\n");

    status = VerifyKernelSignature(ImageHandle, kernel_buffer, kernel_size,
                                   KERNEL_SIGNATURE_FILENAME);

    if (EFI_ERROR(status)) {
        if (secure_boot_enabled) {
            PrintError(L"Kernel signature verification FAILED", status);
            Print(
                L"  Cannot boot unsigned kernel with Secure Boot enabled\r\n");
            goto error;
        } else {
            Print(L"  [WARN] Signature verification failed, continuing "
                  L"anyway\r\n");
        }
    } else {
        Print(L"  [OK] Kernel signature verified (ML-DSA)\r\n");
        pqc_verified = TRUE;
        g_boot_info.pqc_verified = 1;
        g_boot_info.flags |= BOOT_FLAG_PQC_VERIFIED;
    }

    /* ========== Phase 6: Get Memory Map ========== */
    Print(L"\r\n[Phase 6] Retrieving memory map...\r\n");

    status = GetMemoryMap(&memory_map, &memory_map_size, &memory_map_key,
                          &desc_size, &desc_version);
    if (EFI_ERROR(status)) {
        PrintError(L"Failed to get memory map", status);
        goto error;
    }

    Print(L"  [OK] Memory map retrieved (%lu entries)\r\n",
          memory_map_size / desc_size);

    /* ========== Phase 7: Prepare Boot Info ========== */
    Print(L"\r\n[Phase 7] Preparing boot information...\r\n");

    status =
        PrepareBootInfo(kernel_buffer, kernel_size, entry_point,
                        memory_map_size, memory_map, desc_size, desc_version);
    if (EFI_ERROR(status)) {
        PrintError(L"Failed to prepare boot info", status);
        goto error;
    }
    Print(L"  [OK] Boot information prepared\r\n");

    /* ========== Phase 8: Exit Boot Services ========== */
    Print(L"\r\n[Phase 8] Exiting boot services...\r\n");
    Print(L"  Transferring control to QuantaVirt kernel...\r\n\r\n");

    /* We need to get a fresh memory map right before ExitBootServices */
    gBootServices->FreePool(memory_map);

    status = GetMemoryMap(&memory_map, &memory_map_size, &memory_map_key,
                          &desc_size, &desc_version);
    if (EFI_ERROR(status)) {
        PrintError(L"Failed to get final memory map", status);
        goto error;
    }

    /* Update boot info with final memory map */
    g_boot_info.memory_map_addr = (UINT64)memory_map;
    g_boot_info.memory_map_size = memory_map_size;
    g_boot_info.memory_map_desc_size = desc_size;
    g_boot_info.memory_map_desc_version = desc_version;

    /* Exit boot services - point of no return */
    status = gBootServices->ExitBootServices(ImageHandle, memory_map_key);
    if (EFI_ERROR(status)) {
        /* Memory map may have changed, try again */
        status = GetMemoryMap(&memory_map, &memory_map_size, &memory_map_key,
                              &desc_size, &desc_version);
        if (EFI_ERROR(status)) {
            /* Cannot recover at this point */
            while (1) {
                __asm__ volatile("hlt");
            }
        }

        g_boot_info.memory_map_addr = (UINT64)memory_map;
        g_boot_info.memory_map_size = memory_map_size;

        status = gBootServices->ExitBootServices(ImageHandle, memory_map_key);
        if (EFI_ERROR(status)) {
            while (1) {
                __asm__ volatile("hlt");
            }
        }
    }

    /* ========== Phase 9: Jump to Kernel ========== */
    /* At this point, boot services are no longer available.
     * We can only use runtime services.
     * Jump to kernel entry point with boot info pointer.
     */

    /* Kernel entry function prototype:
     * void kernel_entry(struct quantavirt_boot_info *boot_info);
     */
    typedef void (*kernel_entry_t)(struct quantavirt_boot_info *);
    kernel_entry_t kernel_entry = (kernel_entry_t)entry_point;

    /* Call kernel */
    kernel_entry(&g_boot_info);

    /* Should never reach here */
    while (1) {
        __asm__ volatile("hlt");
    }

    return EFI_SUCCESS;

error:
    Print(L"\r\n*** Boot failed ***\r\n");
    WaitForKey();
    return status;
}

#endif /* QUANTAVIRT_UEFI_BUILD */