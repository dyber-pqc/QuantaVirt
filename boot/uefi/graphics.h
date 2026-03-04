/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Graphics Header
 * File: boot/uefi/graphics.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_GRAPHICS_H
#define QUANTAVIRT_GRAPHICS_H

#ifdef QUANTAVIRT_UEFI_BUILD

#include <Uefi.h>
#include <Protocol/GraphicsOutput.h>

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Graphics information structure
 * 
 * This structure holds graphics mode information that can be passed
 * to the hypervisor after ExitBootServices().
 */
typedef struct {
    /* Resolution */
    UINT32                          HorizontalResolution;
    UINT32                          VerticalResolution;
    UINT32                          PixelsPerScanLine;
    
    /* Pixel format */
    EFI_GRAPHICS_PIXEL_FORMAT       PixelFormat;
    
    /* Framebuffer */
    EFI_PHYSICAL_ADDRESS            FrameBufferBase;
    UINTN                           FrameBufferSize;
    
    /* Mode information */
    UINT32                          CurrentMode;
    UINT32                          MaxMode;
    
    /* GOP Protocol (only valid before ExitBootServices) */
    EFI_GRAPHICS_OUTPUT_PROTOCOL    *GopProtocol;
} QUANTAVIRT_GRAPHICS_INFO;

/* ===========================================================================
 * Color Definitions
 * ===========================================================================
 */

#define GRAPHICS_COLOR_BLACK            0x00000000
#define GRAPHICS_COLOR_WHITE            0xFFFFFFFF
#define GRAPHICS_COLOR_RED              0x00FF0000
#define GRAPHICS_COLOR_GREEN            0x0000FF00
#define GRAPHICS_COLOR_BLUE             0x000000FF
#define GRAPHICS_COLOR_YELLOW           0x00FFFF00
#define GRAPHICS_COLOR_CYAN             0x0000FFFF
#define GRAPHICS_COLOR_MAGENTA          0x00FF00FF
#define GRAPHICS_COLOR_GRAY             0x00808080
#define GRAPHICS_COLOR_DARK_GRAY        0x00404040
#define GRAPHICS_COLOR_LIGHT_GRAY       0x00C0C0C0

/* QuantaVirt branding colors */
#define GRAPHICS_COLOR_QV_BG            0x001A1A2E
#define GRAPHICS_COLOR_QV_ACCENT        0x00E94560
#define GRAPHICS_COLOR_QV_TEXT          0x00EAEAEA

/* ===========================================================================
 * Initialization Functions
 * ===========================================================================
 */

/**
 * Initialize GOP protocol
 */
EFI_STATUS
EFIAPI
GraphicsInit(
    VOID
    );

/**
 * Get graphics information structure
 */
QUANTAVIRT_GRAPHICS_INFO *
EFIAPI
GraphicsGetInfo(
    VOID
    );

/**
 * Check if graphics are available
 */
BOOLEAN
EFIAPI
GraphicsAvailable(
    VOID
    );

/* ===========================================================================
 * Mode Selection Functions
 * ===========================================================================
 */

/**
 * Query information about a specific graphics mode
 */
EFI_STATUS
EFIAPI
GraphicsQueryMode(
    IN  UINT32                          ModeNumber,
    OUT EFI_GRAPHICS_OUTPUT_MODE_INFORMATION **Info
    );

/**
 * Set graphics mode by mode number
 */
EFI_STATUS
EFIAPI
GraphicsSetMode(
    IN UINT32 ModeNumber
    );

/**
 * Find and set the best available graphics mode
 */
EFI_STATUS
EFIAPI
GraphicsSetBestMode(
    VOID
    );

/**
 * Find mode with specific resolution
 */
EFI_STATUS
EFIAPI
GraphicsFindMode(
    IN  UINT32  Width,
    IN  UINT32  Height,
    OUT UINT32  *ModeNumber
    );

/* ===========================================================================
 * Framebuffer Drawing Functions
 * ===========================================================================
 */

/**
 * Get pointer to framebuffer
 */
UINT32 *
EFIAPI
GraphicsGetFrameBuffer(
    VOID
    );

/**
 * Put a pixel at specified coordinates
 */
VOID
EFIAPI
GraphicsPutPixel(
    IN UINT32 X,
    IN UINT32 Y,
    IN UINT32 Color
    );

/**
 * Fill rectangle with color
 */
VOID
EFIAPI
GraphicsFillRect(
    IN UINT32 X,
    IN UINT32 Y,
    IN UINT32 Width,
    IN UINT32 Height,
    IN UINT32 Color
    );

/**
 * Clear screen with specified color
 */
VOID
EFIAPI
GraphicsClearScreen(
    IN UINT32 Color
    );

/**
 * Draw horizontal line
 */
VOID
EFIAPI
GraphicsDrawHLine(
    IN UINT32 X1,
    IN UINT32 X2,
    IN UINT32 Y,
    IN UINT32 Color
    );

/**
 * Draw vertical line
 */
VOID
EFIAPI
GraphicsDrawVLine(
    IN UINT32 X,
    IN UINT32 Y1,
    IN UINT32 Y2,
    IN UINT32 Color
    );

/**
 * Draw rectangle outline
 */
VOID
EFIAPI
GraphicsDrawRect(
    IN UINT32 X,
    IN UINT32 Y,
    IN UINT32 Width,
    IN UINT32 Height,
    IN UINT32 Color
    );

/* ===========================================================================
 * Blit Functions
 * ===========================================================================
 */

/**
 * Copy screen region (Blt operation)
 */
EFI_STATUS
EFIAPI
GraphicsBltCopy(
    IN UINT32 SourceX,
    IN UINT32 SourceY,
    IN UINT32 DestX,
    IN UINT32 DestY,
    IN UINT32 Width,
    IN UINT32 Height
    );

/**
 * Draw bitmap to screen
 */
EFI_STATUS
EFIAPI
GraphicsDrawBitmap(
    IN UINT32   X,
    IN UINT32   Y,
    IN UINT32   Width,
    IN UINT32   Height,
    IN UINT32   *BitmapData
    );

/* ===========================================================================
 * Boot Screen Functions
 * ===========================================================================
 */

/**
 * Draw QuantaVirt boot splash screen
 */
VOID
EFIAPI
GraphicsDrawBootScreen(
    VOID
    );

/**
 * Update boot progress bar
 */
VOID
EFIAPI
GraphicsUpdateProgress(
    IN UINT32 Progress
    );

/**
 * Display boot status message
 */
VOID
EFIAPI
GraphicsSetStatus(
    IN CHAR16 *Message
    );

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Prepare graphics for handoff to hypervisor
 */
EFI_STATUS
EFIAPI
GraphicsPrepareHandoff(
    OUT QUANTAVIRT_GRAPHICS_INFO *Info
    );

/**
 * Print graphics mode information to console
 */
VOID
EFIAPI
GraphicsPrintInfo(
    VOID
    );

/**
 * List all available graphics modes
 */
VOID
EFIAPI
GraphicsListModes(
    VOID
    );

#endif /* QUANTAVIRT_UEFI_BUILD */

#endif /* QUANTAVIRT_GRAPHICS_H */
