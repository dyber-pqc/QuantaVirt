/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Boot Services Wrapper
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Wrapper functions for UEFI Boot Services. Provides a cleaner interface
 * for the bootloader to interact with firmware services.
 * ===========================================================================
 */

#ifdef QUANTAVIRT_UEFI_BUILD

#include <efi.h>
#include <efilib.h>

#include "boot_services.h"
#include "uefi_common.h"

/* ============================================================================
 * External References
 * ============================================================================
 */

extern EFI_HANDLE gImageHandle;
extern EFI_SYSTEM_TABLE *gSystemTable;
extern EFI_BOOT_SERVICES *gBootServices;

/* ============================================================================
 * Global State
 * ============================================================================
 */

static BOOLEAN g_boot_services_initialized = FALSE;
static EFI_LOADED_IMAGE_PROTOCOL *g_loaded_image = NULL;
static EFI_DEVICE_PATH_PROTOCOL *g_device_path = NULL;

/* ============================================================================
 * Initialization
 * ============================================================================
 */

/**
 * InitializeBootServices - Initialize boot services wrapper
 * @ImageHandle: Handle to loaded image
 * @SystemTable: EFI System Table
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
InitializeBootServices(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_STATUS status;

    if (g_boot_services_initialized) {
        return EFI_SUCCESS;
    }

    /* Get Loaded Image Protocol */
    status = gBootServices->HandleProtocol(
        ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&g_loaded_image);
    if (EFI_ERROR(status)) {
        return status;
    }

    /* Get Device Path Protocol */
    status = gBootServices->HandleProtocol(
        ImageHandle, &gEfiDevicePathProtocolGuid, (VOID **)&g_device_path);
    /* Device path is optional, don't fail if not available */

    /* Disable watchdog timer */
    status = gBootServices->SetWatchdogTimer(0, 0, 0, NULL);
    if (EFI_ERROR(status)) {
        /* Non-fatal, continue */
    }

    g_boot_services_initialized = TRUE;

    return EFI_SUCCESS;
}

/* ============================================================================
 * Memory Allocation
 * ============================================================================
 */

/**
 * AllocatePages - Allocate memory pages
 * @Type: Allocation type (AllocateAnyPages, AllocateMaxAddress,
 * AllocateAddress)
 * @MemoryType: EFI memory type
 * @Pages: Number of pages to allocate
 * @Memory: Pointer to receive allocated address
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
AllocatePages(EFI_ALLOCATE_TYPE Type, EFI_MEMORY_TYPE MemoryType, UINTN Pages,
              EFI_PHYSICAL_ADDRESS *Memory) {
    return gBootServices->AllocatePages(Type, MemoryType, Pages, Memory);
}

/**
 * FreePages - Free previously allocated pages
 * @Memory: Address of pages to free
 * @Pages: Number of pages to free
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
FreePages(EFI_PHYSICAL_ADDRESS Memory, UINTN Pages) {
    return gBootServices->FreePages(Memory, Pages);
}

/**
 * AllocatePool - Allocate memory from pool
 * @PoolType: EFI memory type for pool
 * @Size: Number of bytes to allocate
 * @Buffer: Pointer to receive allocated buffer
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
AllocatePool(EFI_MEMORY_TYPE PoolType, UINTN Size, VOID **Buffer) {
    return gBootServices->AllocatePool(PoolType, Size, Buffer);
}

/**
 * FreePool - Free pool memory
 * @Buffer: Buffer to free
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
FreePool(VOID *Buffer) { return gBootServices->FreePool(Buffer); }

/**
 * AllocateAlignedPages - Allocate pages with specific alignment
 * @Pages: Number of pages
 * @Alignment: Required alignment (must be power of 2)
 * @Memory: Output for allocated address
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
AllocateAlignedPages(UINTN Pages, UINTN Alignment,
                     EFI_PHYSICAL_ADDRESS *Memory) {
    EFI_STATUS status;
    EFI_PHYSICAL_ADDRESS addr;
    UINTN extra_pages;

    /* If alignment is page size or less, use normal allocation */
    if (Alignment <= EFI_PAGE_SIZE) {
        return gBootServices->AllocatePages(AllocateAnyPages, EfiLoaderData,
                                            Pages, Memory);
    }

    /* Calculate extra pages needed for alignment */
    extra_pages = Alignment / EFI_PAGE_SIZE;

    /* Allocate with extra pages */
    status = gBootServices->AllocatePages(AllocateAnyPages, EfiLoaderData,
                                          Pages + extra_pages, &addr);
    if (EFI_ERROR(status)) {
        return status;
    }

    /* Calculate aligned address */
    EFI_PHYSICAL_ADDRESS aligned_addr =
        (addr + Alignment - 1) & ~(Alignment - 1);

    /* Free unused pages at the beginning */
    if (aligned_addr > addr) {
        UINTN prefix_pages = (aligned_addr - addr) / EFI_PAGE_SIZE;
        gBootServices->FreePages(addr, prefix_pages);
    }

    /* Free unused pages at the end */
    UINTN used_pages = Pages;
    EFI_PHYSICAL_ADDRESS end_addr = aligned_addr + (Pages * EFI_PAGE_SIZE);
    EFI_PHYSICAL_ADDRESS alloc_end =
        addr + ((Pages + extra_pages) * EFI_PAGE_SIZE);
    if (alloc_end > end_addr) {
        UINTN suffix_pages = (alloc_end - end_addr) / EFI_PAGE_SIZE;
        gBootServices->FreePages(end_addr, suffix_pages);
    }

    *Memory = aligned_addr;
    return EFI_SUCCESS;
}

/* ============================================================================
 * Protocol Handling
 * ============================================================================
 */

/**
 * LocateProtocol - Locate a protocol interface
 * @Protocol: Protocol GUID
 * @Registration: Optional registration key
 * @Interface: Output for protocol interface
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
LocateProtocol(EFI_GUID *Protocol, VOID *Registration, VOID **Interface) {
    return gBootServices->LocateProtocol(Protocol, Registration, Interface);
}

/**
 * HandleProtocol - Get protocol interface from handle
 * @Handle: Handle to query
 * @Protocol: Protocol GUID
 * @Interface: Output for protocol interface
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
HandleProtocol(EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface) {
    return gBootServices->HandleProtocol(Handle, Protocol, Interface);
}

/**
 * LocateHandleBuffer - Locate all handles supporting a protocol
 * @SearchType: Search criteria type
 * @Protocol: Protocol GUID (optional)
 * @SearchKey: Search key (optional)
 * @NoHandles: Output for number of handles
 * @Buffer: Output for handle buffer (caller must free)
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
LocateHandleBuffer(EFI_LOCATE_SEARCH_TYPE SearchType, EFI_GUID *Protocol,
                   VOID *SearchKey, UINTN *NoHandles, EFI_HANDLE **Buffer) {
    return gBootServices->LocateHandleBuffer(SearchType, Protocol, SearchKey,
                                             NoHandles, Buffer);
}

/**
 * OpenProtocol - Open a protocol on a handle
 * @Handle: Handle to open protocol on
 * @Protocol: Protocol GUID
 * @Interface: Output for protocol interface
 * @AgentHandle: Agent opening the protocol
 * @ControllerHandle: Controller handle (optional)
 * @Attributes: Open attributes
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
OpenProtocol(EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface,
             EFI_HANDLE AgentHandle, EFI_HANDLE ControllerHandle,
             UINT32 Attributes) {
    return gBootServices->OpenProtocol(Handle, Protocol, Interface, AgentHandle,
                                       ControllerHandle, Attributes);
}

/**
 * CloseProtocol - Close a protocol on a handle
 * @Handle: Handle to close protocol on
 * @Protocol: Protocol GUID
 * @AgentHandle: Agent that opened the protocol
 * @ControllerHandle: Controller handle
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
CloseProtocol(EFI_HANDLE Handle, EFI_GUID *Protocol, EFI_HANDLE AgentHandle,
              EFI_HANDLE ControllerHandle) {
    return gBootServices->CloseProtocol(Handle, Protocol, AgentHandle,
                                        ControllerHandle);
}

/* ============================================================================
 * Event Services
 * ============================================================================
 */

/**
 * CreateEvent - Create an event
 * @Type: Event type
 * @NotifyTpl: Task priority level for notification
 * @NotifyFunction: Notification callback
 * @NotifyContext: Context for callback
 * @Event: Output for created event
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
CreateEvent(UINT32 Type, EFI_TPL NotifyTpl, EFI_EVENT_NOTIFY NotifyFunction,
            VOID *NotifyContext, EFI_EVENT *Event) {
    return gBootServices->CreateEvent(Type, NotifyTpl, NotifyFunction,
                                      NotifyContext, Event);
}

/**
 * SetTimer - Set a timer event
 * @Event: Event to set timer on
 * @Type: Timer type
 * @TriggerTime: Trigger time in 100ns units
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
SetTimer(EFI_EVENT Event, EFI_TIMER_DELAY Type, UINT64 TriggerTime) {
    return gBootServices->SetTimer(Event, Type, TriggerTime);
}

/**
 * WaitForEvent - Wait for events
 * @NumberOfEvents: Number of events to wait for
 * @Event: Array of events
 * @Index: Output for triggered event index
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
WaitForEvent(UINTN NumberOfEvents, EFI_EVENT *Event, UINTN *Index) {
    return gBootServices->WaitForEvent(NumberOfEvents, Event, Index);
}

/**
 * CloseEvent - Close an event
 * @Event: Event to close
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
CloseEvent(EFI_EVENT Event) { return gBootServices->CloseEvent(Event); }

/* ============================================================================
 * Image Services
 * ============================================================================
 */

/**
 * LoadImage - Load an EFI image
 * @BootPolicy: TRUE for boot option
 * @ParentImageHandle: Parent image handle
 * @DevicePath: Path to image
 * @SourceBuffer: Optional image buffer
 * @SourceSize: Size of source buffer
 * @ImageHandle: Output for loaded image handle
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
LoadImage(BOOLEAN BootPolicy, EFI_HANDLE ParentImageHandle,
          EFI_DEVICE_PATH_PROTOCOL *DevicePath, VOID *SourceBuffer,
          UINTN SourceSize, EFI_HANDLE *ImageHandle) {
    return gBootServices->LoadImage(BootPolicy, ParentImageHandle, DevicePath,
                                    SourceBuffer, SourceSize, ImageHandle);
}

/**
 * StartImage - Start a loaded image
 * @ImageHandle: Handle of image to start
 * @ExitDataSize: Output for exit data size
 * @ExitData: Output for exit data
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
StartImage(EFI_HANDLE ImageHandle, UINTN *ExitDataSize, CHAR16 **ExitData) {
    return gBootServices->StartImage(ImageHandle, ExitDataSize, ExitData);
}

/**
 * UnloadImage - Unload an image
 * @ImageHandle: Handle of image to unload
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
UnloadImage(EFI_HANDLE ImageHandle) {
    return gBootServices->UnloadImage(ImageHandle);
}

/* ============================================================================
 * Miscellaneous Services
 * ============================================================================
 */

/**
 * Stall - Stall execution for specified microseconds
 * @Microseconds: Number of microseconds to stall
 *
 * Returns: EFI_SUCCESS
 */
EFI_STATUS
Stall(UINTN Microseconds) { return gBootServices->Stall(Microseconds); }

/**
 * SetWatchdogTimer - Set watchdog timer
 * @Timeout: Timeout in seconds (0 to disable)
 * @WatchdogCode: Code to log on timeout
 * @DataSize: Size of watchdog data
 * @WatchdogData: Data to log on timeout
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
SetWatchdogTimer(UINTN Timeout, UINT64 WatchdogCode, UINTN DataSize,
                 CHAR16 *WatchdogData) {
    return gBootServices->SetWatchdogTimer(Timeout, WatchdogCode, DataSize,
                                           WatchdogData);
}

/**
 * CopyMem - Copy memory
 * @Destination: Destination buffer
 * @Source: Source buffer
 * @Length: Number of bytes to copy
 */
VOID CopyMem(VOID *Destination, VOID *Source, UINTN Length) {
    gBootServices->CopyMem(Destination, Source, Length);
}

/**
 * SetMem - Set memory
 * @Buffer: Buffer to set
 * @Size: Number of bytes
 * @Value: Value to set
 */
VOID SetMem(VOID *Buffer, UINTN Size, UINT8 Value) {
    gBootServices->SetMem(Buffer, Size, Value);
}

/**
 * CompareMem - Compare memory regions
 * @Destination: First buffer
 * @Source: Second buffer
 * @Length: Number of bytes to compare
 *
 * Returns: 0 if equal, non-zero otherwise
 */
INTN CompareMem(VOID *Destination, VOID *Source, UINTN Length) {
    UINT8 *d = (UINT8 *)Destination;
    UINT8 *s = (UINT8 *)Source;

    while (Length--) {
        if (*d != *s) {
            return *d - *s;
        }
        d++;
        s++;
    }

    return 0;
}

/* ============================================================================
 * File System Access
 * ============================================================================
 */

/**
 * OpenVolume - Open the volume containing this image
 * @FileSystem: Output for file system protocol
 * @Root: Output for root directory handle
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
OpenVolume(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL **FileSystem,
           EFI_FILE_PROTOCOL **Root) {
    EFI_STATUS status;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs;

    if (!g_loaded_image) {
        return EFI_NOT_READY;
    }

    /* Get file system protocol from device handle */
    status = gBootServices->HandleProtocol(g_loaded_image->DeviceHandle,
                                           &gEfiSimpleFileSystemProtocolGuid,
                                           (VOID **)&fs);
    if (EFI_ERROR(status)) {
        return status;
    }

    /* Open volume */
    status = fs->OpenVolume(fs, Root);
    if (EFI_ERROR(status)) {
        return status;
    }

    if (FileSystem) {
        *FileSystem = fs;
    }

    return EFI_SUCCESS;
}

/**
 * OpenFile - Open a file by path
 * @Root: Root directory handle
 * @FileName: File path (Unicode)
 * @Mode: Open mode (EFI_FILE_MODE_READ, etc.)
 * @File: Output for file handle
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
OpenFile(EFI_FILE_PROTOCOL *Root, CHAR16 *FileName, UINT64 Mode,
         EFI_FILE_PROTOCOL **File) {
    return Root->Open(Root, File, FileName, Mode, 0);
}

/**
 * ReadFile - Read entire file into buffer
 * @File: File handle
 * @Buffer: Output buffer (allocated by this function)
 * @Size: Output for file size
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
ReadFile(EFI_FILE_PROTOCOL *File, VOID **Buffer, UINTN *Size) {
    EFI_STATUS status;
    EFI_FILE_INFO *file_info;
    UINTN file_info_size;
    UINTN file_size;
    VOID *file_buffer;

    /* Get file info to determine size */
    file_info_size = sizeof(EFI_FILE_INFO) + 256 * sizeof(CHAR16);
    status = gBootServices->AllocatePool(EfiLoaderData, file_info_size,
                                         (VOID **)&file_info);
    if (EFI_ERROR(status)) {
        return status;
    }

    status = File->GetInfo(File, &gEfiFileInfoGuid, &file_info_size, file_info);
    if (EFI_ERROR(status)) {
        gBootServices->FreePool(file_info);
        return status;
    }

    file_size = file_info->FileSize;
    gBootServices->FreePool(file_info);

    /* Allocate buffer for file contents */
    status =
        gBootServices->AllocatePool(EfiLoaderData, file_size, &file_buffer);
    if (EFI_ERROR(status)) {
        return status;
    }

    /* Read file */
    status = File->Read(File, &file_size, file_buffer);
    if (EFI_ERROR(status)) {
        gBootServices->FreePool(file_buffer);
        return status;
    }

    *Buffer = file_buffer;
    *Size = file_size;

    return EFI_SUCCESS;
}

/**
 * CloseFile - Close a file handle
 * @File: File handle to close
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
CloseFile(EFI_FILE_PROTOCOL *File) { return File->Close(File); }

/* ============================================================================
 * Console I/O
 * ============================================================================
 */

/**
 * ConsolePrint - Print to console output
 * @Format: Format string (Unicode)
 *
 * Note: This is a simple wrapper, doesn't support all printf formats
 */
VOID ConsolePrint(CHAR16 *String) {
    if (gSystemTable && gSystemTable->ConOut) {
        gSystemTable->ConOut->OutputString(gSystemTable->ConOut, String);
    }
}

/**
 * ConsoleClear - Clear console screen
 */
VOID ConsoleClear(VOID) {
    if (gSystemTable && gSystemTable->ConOut) {
        gSystemTable->ConOut->ClearScreen(gSystemTable->ConOut);
    }
}

/**
 * ConsoleSetColor - Set console text color
 * @Attribute: Color attribute
 */
VOID ConsoleSetColor(UINTN Attribute) {
    if (gSystemTable && gSystemTable->ConOut) {
        gSystemTable->ConOut->SetAttribute(gSystemTable->ConOut, Attribute);
    }
}

/**
 * ConsoleReadKey - Read a key from console input
 * @Key: Output for key data
 * @Wait: If TRUE, wait for key press
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
ConsoleReadKey(EFI_INPUT_KEY *Key, BOOLEAN Wait) {
    EFI_STATUS status;

    if (Wait) {
        UINTN index;
        status = gBootServices->WaitForEvent(
            1, &gSystemTable->ConIn->WaitForKey, &index);
        if (EFI_ERROR(status)) {
            return status;
        }
    }

    return gSystemTable->ConIn->ReadKeyStroke(gSystemTable->ConIn, Key);
}

/* ============================================================================
 * Loaded Image Information
 * ============================================================================
 */

/**
 * GetLoadedImageInfo - Get information about loaded image
 * @ImageBase: Output for image base address
 * @ImageSize: Output for image size
 * @DeviceHandle: Output for device handle
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
GetLoadedImageInfo(VOID **ImageBase, UINT64 *ImageSize,
                   EFI_HANDLE *DeviceHandle) {
    if (!g_loaded_image) {
        return EFI_NOT_READY;
    }

    if (ImageBase) {
        *ImageBase = g_loaded_image->ImageBase;
    }

    if (ImageSize) {
        *ImageSize = g_loaded_image->ImageSize;
    }

    if (DeviceHandle) {
        *DeviceHandle = g_loaded_image->DeviceHandle;
    }

    return EFI_SUCCESS;
}

/**
 * GetImageDevicePath - Get device path of loaded image
 * @DevicePath: Output for device path
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
GetImageDevicePath(EFI_DEVICE_PATH_PROTOCOL **DevicePath) {
    if (!g_device_path) {
        return EFI_NOT_FOUND;
    }

    *DevicePath = g_device_path;
    return EFI_SUCCESS;
}

#endif /* QUANTAVIRT_UEFI_BUILD */