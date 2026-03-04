/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Boot Services Header
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Wrapper functions for UEFI Boot Services. Provides a cleaner interface
 * for the bootloader to interact with firmware services.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_SERVICES_H
#define QUANTAVIRT_BOOT_SERVICES_H

#include <efi.h>
#include <efilib.h>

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
InitializeBootServices(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

/* ============================================================================
 * Memory Allocation
 * ============================================================================
 */

/**
 * AllocatePages - Allocate memory pages
 * @Type: Allocation type (AllocateAnyPages, AllocateMaxAddress, AllocateAddress)
 * @MemoryType: EFI memory type
 * @Pages: Number of pages to allocate
 * @Memory: Pointer to receive allocated address
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
AllocatePages(
    EFI_ALLOCATE_TYPE Type,
    EFI_MEMORY_TYPE MemoryType,
    UINTN Pages,
    EFI_PHYSICAL_ADDRESS *Memory
);

/**
 * FreePages - Free previously allocated pages
 * @Memory: Address of pages to free
 * @Pages: Number of pages to free
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
FreePages(EFI_PHYSICAL_ADDRESS Memory, UINTN Pages);

/**
 * AllocatePool - Allocate memory from pool
 * @PoolType: EFI memory type for pool
 * @Size: Number of bytes to allocate
 * @Buffer: Pointer to receive allocated buffer
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
AllocatePool(EFI_MEMORY_TYPE PoolType, UINTN Size, VOID **Buffer);

/**
 * FreePool - Free pool memory
 * @Buffer: Buffer to free
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
FreePool(VOID *Buffer);

/**
 * AllocateAlignedPages - Allocate pages with specific alignment
 * @Pages: Number of pages
 * @Alignment: Required alignment (must be power of 2)
 * @Memory: Output for allocated address
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
AllocateAlignedPages(
    UINTN Pages,
    UINTN Alignment,
    EFI_PHYSICAL_ADDRESS *Memory
);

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
LocateProtocol(EFI_GUID *Protocol, VOID *Registration, VOID **Interface);

/**
 * HandleProtocol - Get protocol interface from handle
 * @Handle: Handle to query
 * @Protocol: Protocol GUID
 * @Interface: Output for protocol interface
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
HandleProtocol(EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface);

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
LocateHandleBuffer(
    EFI_LOCATE_SEARCH_TYPE SearchType,
    EFI_GUID *Protocol,
    VOID *SearchKey,
    UINTN *NoHandles,
    EFI_HANDLE **Buffer
);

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
OpenProtocol(
    EFI_HANDLE Handle,
    EFI_GUID *Protocol,
    VOID **Interface,
    EFI_HANDLE AgentHandle,
    EFI_HANDLE ControllerHandle,
    UINT32 Attributes
);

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
CloseProtocol(
    EFI_HANDLE Handle,
    EFI_GUID *Protocol,
    EFI_HANDLE AgentHandle,
    EFI_HANDLE ControllerHandle
);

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
CreateEvent(
    UINT32 Type,
    EFI_TPL NotifyTpl,
    EFI_EVENT_NOTIFY NotifyFunction,
    VOID *NotifyContext,
    EFI_EVENT *Event
);

/**
 * SetTimer - Set a timer event
 * @Event: Event to set timer on
 * @Type: Timer type
 * @TriggerTime: Trigger time in 100ns units
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
SetTimer(EFI_EVENT Event, EFI_TIMER_DELAY Type, UINT64 TriggerTime);

/**
 * WaitForEvent - Wait for events
 * @NumberOfEvents: Number of events to wait for
 * @Event: Array of events
 * @Index: Output for triggered event index
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
WaitForEvent(UINTN NumberOfEvents, EFI_EVENT *Event, UINTN *Index);

/**
 * CloseEvent - Close an event
 * @Event: Event to close
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
CloseEvent(EFI_EVENT Event);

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
LoadImage(
    BOOLEAN BootPolicy,
    EFI_HANDLE ParentImageHandle,
    EFI_DEVICE_PATH_PROTOCOL *DevicePath,
    VOID *SourceBuffer,
    UINTN SourceSize,
    EFI_HANDLE *ImageHandle
);

/**
 * StartImage - Start a loaded image
 * @ImageHandle: Handle of image to start
 * @ExitDataSize: Output for exit data size
 * @ExitData: Output for exit data
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
StartImage(EFI_HANDLE ImageHandle, UINTN *ExitDataSize, CHAR16 **ExitData);

/**
 * UnloadImage - Unload an image
 * @ImageHandle: Handle of image to unload
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
UnloadImage(EFI_HANDLE ImageHandle);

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
Stall(UINTN Microseconds);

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
SetWatchdogTimer(
    UINTN Timeout,
    UINT64 WatchdogCode,
    UINTN DataSize,
    CHAR16 *WatchdogData
);

/**
 * CopyMem - Copy memory
 * @Destination: Destination buffer
 * @Source: Source buffer
 * @Length: Number of bytes to copy
 */
VOID
CopyMem(VOID *Destination, VOID *Source, UINTN Length);

/**
 * SetMem - Set memory
 * @Buffer: Buffer to set
 * @Size: Number of bytes
 * @Value: Value to set
 */
VOID
SetMem(VOID *Buffer, UINTN Size, UINT8 Value);

/**
 * CompareMem - Compare memory regions
 * @Destination: First buffer
 * @Source: Second buffer
 * @Length: Number of bytes to compare
 *
 * Returns: 0 if equal, non-zero otherwise
 */
INTN
CompareMem(VOID *Destination, VOID *Source, UINTN Length);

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
OpenVolume(
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL **FileSystem,
    EFI_FILE_PROTOCOL **Root
);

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
OpenFile(
    EFI_FILE_PROTOCOL *Root,
    CHAR16 *FileName,
    UINT64 Mode,
    EFI_FILE_PROTOCOL **File
);

/**
 * ReadFile - Read entire file into buffer
 * @File: File handle
 * @Buffer: Output buffer (allocated by this function)
 * @Size: Output for file size
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
ReadFile(EFI_FILE_PROTOCOL *File, VOID **Buffer, UINTN *Size);

/**
 * CloseFile - Close a file handle
 * @File: File handle to close
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
CloseFile(EFI_FILE_PROTOCOL *File);

/* ============================================================================
 * Console I/O
 * ============================================================================
 */

/**
 * ConsolePrint - Print to console output
 * @String: Unicode string to print
 */
VOID
ConsolePrint(CHAR16 *String);

/**
 * ConsoleClear - Clear console screen
 */
VOID
ConsoleClear(VOID);

/**
 * ConsoleSetColor - Set console text color
 * @Attribute: Color attribute
 */
VOID
ConsoleSetColor(UINTN Attribute);

/**
 * ConsoleReadKey - Read a key from console input
 * @Key: Output for key data
 * @Wait: If TRUE, wait for key press
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
ConsoleReadKey(EFI_INPUT_KEY *Key, BOOLEAN Wait);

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
GetLoadedImageInfo(
    VOID **ImageBase,
    UINT64 *ImageSize,
    EFI_HANDLE *DeviceHandle
);

/**
 * GetImageDevicePath - Get device path of loaded image
 * @DevicePath: Output for device path
 *
 * Returns: EFI_SUCCESS or error status
 */
EFI_STATUS
GetImageDevicePath(EFI_DEVICE_PATH_PROTOCOL **DevicePath);

/* ============================================================================
 * Console Color Attributes
 * ============================================================================
 */

#define CONSOLE_BLACK           0x00
#define CONSOLE_BLUE            0x01
#define CONSOLE_GREEN           0x02
#define CONSOLE_CYAN            0x03
#define CONSOLE_RED             0x04
#define CONSOLE_MAGENTA         0x05
#define CONSOLE_BROWN           0x06
#define CONSOLE_LIGHTGRAY       0x07
#define CONSOLE_DARKGRAY        0x08
#define CONSOLE_LIGHTBLUE       0x09
#define CONSOLE_LIGHTGREEN      0x0A
#define CONSOLE_LIGHTCYAN       0x0B
#define CONSOLE_LIGHTRED        0x0C
#define CONSOLE_LIGHTMAGENTA    0x0D
#define CONSOLE_YELLOW          0x0E
#define CONSOLE_WHITE           0x0F

/* Background colors (shift left by 4) */
#define CONSOLE_BG_BLACK        0x00
#define CONSOLE_BG_BLUE         0x10
#define CONSOLE_BG_GREEN        0x20
#define CONSOLE_BG_CYAN         0x30
#define CONSOLE_BG_RED          0x40
#define CONSOLE_BG_MAGENTA      0x50
#define CONSOLE_BG_BROWN        0x60
#define CONSOLE_BG_LIGHTGRAY    0x70

/* Common combinations */
#define CONSOLE_DEFAULT         (CONSOLE_LIGHTGRAY | CONSOLE_BG_BLACK)
#define CONSOLE_ERROR           (CONSOLE_LIGHTRED | CONSOLE_BG_BLACK)
#define CONSOLE_SUCCESS         (CONSOLE_LIGHTGREEN | CONSOLE_BG_BLACK)
#define CONSOLE_WARNING         (CONSOLE_YELLOW | CONSOLE_BG_BLACK)
#define CONSOLE_INFO            (CONSOLE_LIGHTCYAN | CONSOLE_BG_BLACK)

#endif /* QUANTAVIRT_BOOT_SERVICES_H */
