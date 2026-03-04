/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Graphics Output Protocol Support
 * File: boot/uefi/graphics.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Graphics initialization using UEFI GOP (Graphics Output Protocol).
 * Provides framebuffer access for early boot console and splash screen.
 * ===========================================================================
 */

#ifdef QUANTAVIRT_UEFI_BUILD

#include <Uefi.h>
#include <Library/UefiLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/DebugLib.h>
#include <Protocol/GraphicsOutput.h>

#include "graphics.h"

/* ===========================================================================
 * Constants and Definitions
 * ===========================================================================
 */

/* Preferred resolution settings */
#define PREFERRED_WIDTH         1920
#define PREFERRED_HEIGHT        1080
#define MINIMUM_WIDTH           800
#define MINIMUM_HEIGHT          600

/* Color definitions (32-bit BGRA format) */
#define COLOR_BLACK             0x00000000
#define COLOR_WHITE             0xFFFFFFFF
#define COLOR_RED               0x00FF0000
#define COLOR_GREEN             0x0000FF00
#define COLOR_BLUE              0x000000FF
#define COLOR_QUANTAVIRT_BG     0x001A1A2E  /* Dark blue background */
#define COLOR_QUANTAVIRT_FG     0x00E94560  /* QuantaVirt accent color */
#define COLOR_QUANTAVIRT_TEXT   0x00EAEAEA  /* Light gray text */

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* GOP protocol instance */
static EFI_GRAPHICS_OUTPUT_PROTOCOL *gGop = NULL;

/* Current graphics mode information */
static QUANTAVIRT_GRAPHICS_INFO gGraphicsInfo;

/* Graphics initialized flag */
static BOOLEAN gGraphicsInitialized = FALSE;

/* ===========================================================================
 * GOP Protocol Functions
 * ===========================================================================
 */

/**
 * Locate and initialize GOP protocol
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
GraphicsInit(
    VOID
    )
{
    EFI_STATUS Status;

    if (gGraphicsInitialized) {
        return EFI_SUCCESS;
    }

    /* Locate GOP protocol */
    Status = gBS->LocateProtocol(
        &gEfiGraphicsOutputProtocolGuid,
        NULL,
        (VOID **)&gGop
    );

    if (EFI_ERROR(Status)) {
        DEBUG((DEBUG_ERROR, "Graphics: Failed to locate GOP protocol: %r\n", Status));
        gGop = NULL;
        return Status;
    }

    /* Initialize graphics info structure */
    ZeroMem(&gGraphicsInfo, sizeof(gGraphicsInfo));
    gGraphicsInfo.GopProtocol = gGop;

    /* Get current mode information */
    if (gGop->Mode != NULL && gGop->Mode->Info != NULL) {
        gGraphicsInfo.HorizontalResolution = gGop->Mode->Info->HorizontalResolution;
        gGraphicsInfo.VerticalResolution = gGop->Mode->Info->VerticalResolution;
        gGraphicsInfo.PixelsPerScanLine = gGop->Mode->Info->PixelsPerScanLine;
        gGraphicsInfo.PixelFormat = gGop->Mode->Info->PixelFormat;
        gGraphicsInfo.FrameBufferBase = gGop->Mode->FrameBufferBase;
        gGraphicsInfo.FrameBufferSize = gGop->Mode->FrameBufferSize;
        gGraphicsInfo.CurrentMode = gGop->Mode->Mode;
        gGraphicsInfo.MaxMode = gGop->Mode->MaxMode;
    }

    gGraphicsInitialized = TRUE;

    DEBUG((DEBUG_INFO, "Graphics: Initialized GOP at %dx%d\n",
           gGraphicsInfo.HorizontalResolution,
           gGraphicsInfo.VerticalResolution));

    return EFI_SUCCESS;
}

/**
 * Get graphics information structure
 *
 * @return Pointer to graphics info, or NULL if not initialized
 */
QUANTAVIRT_GRAPHICS_INFO *
EFIAPI
GraphicsGetInfo(
    VOID
    )
{
    if (!gGraphicsInitialized) {
        if (EFI_ERROR(GraphicsInit())) {
            return NULL;
        }
    }

    return &gGraphicsInfo;
}

/**
 * Check if graphics are available
 *
 * @return TRUE if GOP is available and initialized
 */
BOOLEAN
EFIAPI
GraphicsAvailable(
    VOID
    )
{
    return gGraphicsInitialized && gGop != NULL;
}

/* ===========================================================================
 * Mode Selection Functions
 * ===========================================================================
 */

/**
 * Query information about a specific graphics mode
 *
 * @param ModeNumber    Mode number to query
 * @param Info          Pointer to receive mode info
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
GraphicsQueryMode(
    IN  UINT32                          ModeNumber,
    OUT EFI_GRAPHICS_OUTPUT_MODE_INFORMATION **Info
    )
{
    EFI_STATUS Status;
    UINTN SizeOfInfo;

    if (!gGraphicsInitialized || gGop == NULL) {
        return EFI_NOT_READY;
    }

    if (Info == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    Status = gGop->QueryMode(gGop, ModeNumber, &SizeOfInfo, Info);

    return Status;
}

/**
 * Set graphics mode by mode number
 *
 * @param ModeNumber    Mode number to set
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
GraphicsSetMode(
    IN UINT32 ModeNumber
    )
{
    EFI_STATUS Status;

    if (!gGraphicsInitialized || gGop == NULL) {
        return EFI_NOT_READY;
    }

    if (ModeNumber >= gGraphicsInfo.MaxMode) {
        return EFI_INVALID_PARAMETER;
    }

    Status = gGop->SetMode(gGop, ModeNumber);

    if (!EFI_ERROR(Status)) {
        /* Update graphics info */
        gGraphicsInfo.HorizontalResolution = gGop->Mode->Info->HorizontalResolution;
        gGraphicsInfo.VerticalResolution = gGop->Mode->Info->VerticalResolution;
        gGraphicsInfo.PixelsPerScanLine = gGop->Mode->Info->PixelsPerScanLine;
        gGraphicsInfo.PixelFormat = gGop->Mode->Info->PixelFormat;
        gGraphicsInfo.FrameBufferBase = gGop->Mode->FrameBufferBase;
        gGraphicsInfo.FrameBufferSize = gGop->Mode->FrameBufferSize;
        gGraphicsInfo.CurrentMode = ModeNumber;

        DEBUG((DEBUG_INFO, "Graphics: Mode set to %d (%dx%d)\n",
               ModeNumber,
               gGraphicsInfo.HorizontalResolution,
               gGraphicsInfo.VerticalResolution));
    }

    return Status;
}

/**
 * Find and set the best available graphics mode
 *
 * Prefers 1920x1080, falls back to best available 32-bit mode.
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
GraphicsSetBestMode(
    VOID
    )
{
    EFI_STATUS Status;
    UINT32 ModeIndex;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
    UINTN SizeOfInfo;
    UINT32 BestMode;
    UINT32 BestWidth;
    UINT32 BestHeight;
    UINT32 PreferredMode;
    BOOLEAN PreferredFound;

    if (!gGraphicsInitialized || gGop == NULL) {
        return EFI_NOT_READY;
    }

    BestMode = gGraphicsInfo.CurrentMode;
    BestWidth = 0;
    BestHeight = 0;
    PreferredMode = (UINT32)-1;
    PreferredFound = FALSE;

    /* Scan all modes */
    for (ModeIndex = 0; ModeIndex < gGraphicsInfo.MaxMode; ModeIndex++) {
        Status = gGop->QueryMode(gGop, ModeIndex, &SizeOfInfo, &Info);
        if (EFI_ERROR(Status)) {
            continue;
        }

        /* Only consider modes with direct framebuffer access */
        if (Info->PixelFormat != PixelBlueGreenRedReserved8BitPerColor &&
            Info->PixelFormat != PixelRedGreenBlueReserved8BitPerColor) {
            continue;
        }

        /* Check for preferred resolution */
        if (Info->HorizontalResolution == PREFERRED_WIDTH &&
            Info->VerticalResolution == PREFERRED_HEIGHT) {
            PreferredMode = ModeIndex;
            PreferredFound = TRUE;
        }

        /* Track best mode (highest resolution that meets minimum) */
        if (Info->HorizontalResolution >= MINIMUM_WIDTH &&
            Info->VerticalResolution >= MINIMUM_HEIGHT) {
            if (Info->HorizontalResolution * Info->VerticalResolution >
                BestWidth * BestHeight) {
                BestMode = ModeIndex;
                BestWidth = Info->HorizontalResolution;
                BestHeight = Info->VerticalResolution;
            }
        }
    }

    /* Use preferred mode if found, otherwise best mode */
    if (PreferredFound) {
        Status = GraphicsSetMode(PreferredMode);
    } else if (BestWidth > 0) {
        Status = GraphicsSetMode(BestMode);
    } else {
        /* Keep current mode */
        Status = EFI_SUCCESS;
    }

    return Status;
}

/**
 * Find mode with specific resolution
 *
 * @param Width         Desired width
 * @param Height        Desired height
 * @param ModeNumber    Pointer to receive mode number
 *
 * @return EFI_SUCCESS if mode found
 */
EFI_STATUS
EFIAPI
GraphicsFindMode(
    IN  UINT32  Width,
    IN  UINT32  Height,
    OUT UINT32  *ModeNumber
    )
{
    EFI_STATUS Status;
    UINT32 ModeIndex;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
    UINTN SizeOfInfo;

    if (!gGraphicsInitialized || gGop == NULL) {
        return EFI_NOT_READY;
    }

    if (ModeNumber == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    for (ModeIndex = 0; ModeIndex < gGraphicsInfo.MaxMode; ModeIndex++) {
        Status = gGop->QueryMode(gGop, ModeIndex, &SizeOfInfo, &Info);
        if (EFI_ERROR(Status)) {
            continue;
        }

        if (Info->HorizontalResolution == Width &&
            Info->VerticalResolution == Height) {
            *ModeNumber = ModeIndex;
            return EFI_SUCCESS;
        }
    }

    return EFI_NOT_FOUND;
}

/* ===========================================================================
 * Framebuffer Drawing Functions
 * ===========================================================================
 */

/**
 * Get pointer to framebuffer
 *
 * @return Pointer to framebuffer, or NULL if not available
 */
UINT32 *
EFIAPI
GraphicsGetFrameBuffer(
    VOID
    )
{
    if (!gGraphicsInitialized || gGraphicsInfo.FrameBufferBase == 0) {
        return NULL;
    }

    return (UINT32 *)(UINTN)gGraphicsInfo.FrameBufferBase;
}

/**
 * Put a pixel at specified coordinates
 *
 * @param X         X coordinate
 * @param Y         Y coordinate
 * @param Color     32-bit color value
 */
VOID
EFIAPI
GraphicsPutPixel(
    IN UINT32 X,
    IN UINT32 Y,
    IN UINT32 Color
    )
{
    UINT32 *FrameBuffer;

    if (!gGraphicsInitialized) {
        return;
    }

    if (X >= gGraphicsInfo.HorizontalResolution ||
        Y >= gGraphicsInfo.VerticalResolution) {
        return;
    }

    FrameBuffer = GraphicsGetFrameBuffer();
    if (FrameBuffer == NULL) {
        return;
    }

    FrameBuffer[Y * gGraphicsInfo.PixelsPerScanLine + X] = Color;
}

/**
 * Fill rectangle with color
 *
 * @param X         X coordinate of top-left corner
 * @param Y         Y coordinate of top-left corner
 * @param Width     Rectangle width
 * @param Height    Rectangle height
 * @param Color     32-bit color value
 */
VOID
EFIAPI
GraphicsFillRect(
    IN UINT32 X,
    IN UINT32 Y,
    IN UINT32 Width,
    IN UINT32 Height,
    IN UINT32 Color
    )
{
    UINT32 *FrameBuffer;
    UINT32 Row, Col;
    UINT32 EndX, EndY;

    if (!gGraphicsInitialized) {
        return;
    }

    FrameBuffer = GraphicsGetFrameBuffer();
    if (FrameBuffer == NULL) {
        return;
    }

    /* Clamp to screen bounds */
    EndX = X + Width;
    EndY = Y + Height;
    if (EndX > gGraphicsInfo.HorizontalResolution) {
        EndX = gGraphicsInfo.HorizontalResolution;
    }
    if (EndY > gGraphicsInfo.VerticalResolution) {
        EndY = gGraphicsInfo.VerticalResolution;
    }

    for (Row = Y; Row < EndY; Row++) {
        for (Col = X; Col < EndX; Col++) {
            FrameBuffer[Row * gGraphicsInfo.PixelsPerScanLine + Col] = Color;
        }
    }
}

/**
 * Clear screen with specified color
 *
 * @param Color     32-bit color value
 */
VOID
EFIAPI
GraphicsClearScreen(
    IN UINT32 Color
    )
{
    GraphicsFillRect(
        0, 0,
        gGraphicsInfo.HorizontalResolution,
        gGraphicsInfo.VerticalResolution,
        Color
    );
}

/**
 * Draw horizontal line
 *
 * @param X1        Start X coordinate
 * @param X2        End X coordinate
 * @param Y         Y coordinate
 * @param Color     32-bit color value
 */
VOID
EFIAPI
GraphicsDrawHLine(
    IN UINT32 X1,
    IN UINT32 X2,
    IN UINT32 Y,
    IN UINT32 Color
    )
{
    UINT32 *FrameBuffer;
    UINT32 Col;
    UINT32 StartX, EndX;

    if (!gGraphicsInitialized || Y >= gGraphicsInfo.VerticalResolution) {
        return;
    }

    FrameBuffer = GraphicsGetFrameBuffer();
    if (FrameBuffer == NULL) {
        return;
    }

    StartX = (X1 < X2) ? X1 : X2;
    EndX = (X1 < X2) ? X2 : X1;

    if (EndX >= gGraphicsInfo.HorizontalResolution) {
        EndX = gGraphicsInfo.HorizontalResolution - 1;
    }

    for (Col = StartX; Col <= EndX; Col++) {
        FrameBuffer[Y * gGraphicsInfo.PixelsPerScanLine + Col] = Color;
    }
}

/**
 * Draw vertical line
 *
 * @param X         X coordinate
 * @param Y1        Start Y coordinate
 * @param Y2        End Y coordinate
 * @param Color     32-bit color value
 */
VOID
EFIAPI
GraphicsDrawVLine(
    IN UINT32 X,
    IN UINT32 Y1,
    IN UINT32 Y2,
    IN UINT32 Color
    )
{
    UINT32 *FrameBuffer;
    UINT32 Row;
    UINT32 StartY, EndY;

    if (!gGraphicsInitialized || X >= gGraphicsInfo.HorizontalResolution) {
        return;
    }

    FrameBuffer = GraphicsGetFrameBuffer();
    if (FrameBuffer == NULL) {
        return;
    }

    StartY = (Y1 < Y2) ? Y1 : Y2;
    EndY = (Y1 < Y2) ? Y2 : Y1;

    if (EndY >= gGraphicsInfo.VerticalResolution) {
        EndY = gGraphicsInfo.VerticalResolution - 1;
    }

    for (Row = StartY; Row <= EndY; Row++) {
        FrameBuffer[Row * gGraphicsInfo.PixelsPerScanLine + X] = Color;
    }
}

/**
 * Draw rectangle outline
 *
 * @param X         X coordinate of top-left corner
 * @param Y         Y coordinate of top-left corner
 * @param Width     Rectangle width
 * @param Height    Rectangle height
 * @param Color     32-bit color value
 */
VOID
EFIAPI
GraphicsDrawRect(
    IN UINT32 X,
    IN UINT32 Y,
    IN UINT32 Width,
    IN UINT32 Height,
    IN UINT32 Color
    )
{
    /* Top */
    GraphicsDrawHLine(X, X + Width - 1, Y, Color);
    /* Bottom */
    GraphicsDrawHLine(X, X + Width - 1, Y + Height - 1, Color);
    /* Left */
    GraphicsDrawVLine(X, Y, Y + Height - 1, Color);
    /* Right */
    GraphicsDrawVLine(X + Width - 1, Y, Y + Height - 1, Color);
}

/* ===========================================================================
 * Blit Functions
 * ===========================================================================
 */

/**
 * Copy screen region (Blt operation)
 *
 * @param SourceX       Source X coordinate
 * @param SourceY       Source Y coordinate
 * @param DestX         Destination X coordinate
 * @param DestY         Destination Y coordinate
 * @param Width         Region width
 * @param Height        Region height
 *
 * @return EFI_SUCCESS on success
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
    )
{
    EFI_GRAPHICS_OUTPUT_BLT_PIXEL *BltBuffer;
    EFI_STATUS Status;

    if (!gGraphicsInitialized || gGop == NULL) {
        return EFI_NOT_READY;
    }

    /* Use GOP Blt for video-to-video copy */
    Status = gGop->Blt(
        gGop,
        NULL,
        EfiBltVideoToVideo,
        SourceX, SourceY,
        DestX, DestY,
        Width, Height,
        0
    );

    return Status;
}

/**
 * Draw bitmap to screen
 *
 * @param X             Destination X coordinate
 * @param Y             Destination Y coordinate
 * @param Width         Bitmap width
 * @param Height        Bitmap height
 * @param BitmapData    Pointer to bitmap data (32-bit BGRA)
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
GraphicsDrawBitmap(
    IN UINT32   X,
    IN UINT32   Y,
    IN UINT32   Width,
    IN UINT32   Height,
    IN UINT32   *BitmapData
    )
{
    EFI_STATUS Status;

    if (!gGraphicsInitialized || gGop == NULL) {
        return EFI_NOT_READY;
    }

    if (BitmapData == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    /* Use GOP Blt for buffer-to-video copy */
    Status = gGop->Blt(
        gGop,
        (EFI_GRAPHICS_OUTPUT_BLT_PIXEL *)BitmapData,
        EfiBltBufferToVideo,
        0, 0,
        X, Y,
        Width, Height,
        Width * sizeof(UINT32)
    );

    return Status;
}

/* ===========================================================================
 * QuantaVirt Boot Screen Functions
 * ===========================================================================
 */

/**
 * Draw QuantaVirt boot splash screen
 */
VOID
EFIAPI
GraphicsDrawBootScreen(
    VOID
    )
{
    UINT32 CenterX, CenterY;
    UINT32 LogoWidth, LogoHeight;

    if (!gGraphicsInitialized) {
        return;
    }

    /* Clear screen with QuantaVirt background color */
    GraphicsClearScreen(COLOR_QUANTAVIRT_BG);

    /* Calculate center */
    CenterX = gGraphicsInfo.HorizontalResolution / 2;
    CenterY = gGraphicsInfo.VerticalResolution / 2;

    /* Draw simplified logo (stylized "Q" shape) */
    LogoWidth = 120;
    LogoHeight = 120;

    /* Outer circle (as rectangle for simplicity) */
    GraphicsFillRect(
        CenterX - LogoWidth/2,
        CenterY - LogoHeight/2 - 50,
        LogoWidth,
        LogoHeight,
        COLOR_QUANTAVIRT_FG
    );

    /* Inner cutout */
    GraphicsFillRect(
        CenterX - LogoWidth/2 + 20,
        CenterY - LogoHeight/2 - 30,
        LogoWidth - 40,
        LogoHeight - 40,
        COLOR_QUANTAVIRT_BG
    );

    /* "Q" tail */
    GraphicsFillRect(
        CenterX + 10,
        CenterY + 20,
        40,
        15,
        COLOR_QUANTAVIRT_FG
    );

    /* Draw progress bar outline */
    UINT32 BarWidth = 300;
    UINT32 BarHeight = 10;
    UINT32 BarX = CenterX - BarWidth / 2;
    UINT32 BarY = CenterY + 100;

    GraphicsDrawRect(BarX - 1, BarY - 1, BarWidth + 2, BarHeight + 2, COLOR_QUANTAVIRT_TEXT);
}

/**
 * Update boot progress bar
 *
 * @param Progress  Progress percentage (0-100)
 */
VOID
EFIAPI
GraphicsUpdateProgress(
    IN UINT32 Progress
    )
{
    UINT32 CenterX, CenterY;
    UINT32 BarWidth, BarHeight;
    UINT32 BarX, BarY;
    UINT32 FillWidth;

    if (!gGraphicsInitialized) {
        return;
    }

    if (Progress > 100) {
        Progress = 100;
    }

    CenterX = gGraphicsInfo.HorizontalResolution / 2;
    CenterY = gGraphicsInfo.VerticalResolution / 2;

    BarWidth = 300;
    BarHeight = 10;
    BarX = CenterX - BarWidth / 2;
    BarY = CenterY + 100;

    FillWidth = (BarWidth * Progress) / 100;

    /* Clear progress bar area */
    GraphicsFillRect(BarX, BarY, BarWidth, BarHeight, COLOR_QUANTAVIRT_BG);

    /* Fill progress */
    if (FillWidth > 0) {
        GraphicsFillRect(BarX, BarY, FillWidth, BarHeight, COLOR_QUANTAVIRT_FG);
    }
}

/**
 * Display boot status message
 *
 * @param Message   Status message (simple implementation - just clears area)
 */
VOID
EFIAPI
GraphicsSetStatus(
    IN CHAR16 *Message
    )
{
    /* This is a simplified implementation.
     * A full implementation would include font rendering.
     * For now, we rely on the UEFI console for text output.
     */
    if (Message != NULL) {
        Print(L"%s\n", Message);
    }
}

/* ===========================================================================
 * Cleanup Functions
 * ===========================================================================
 */

/**
 * Prepare graphics for handoff to hypervisor
 *
 * This function should be called before ExitBootServices() to ensure
 * the framebuffer information is saved for use by the hypervisor.
 *
 * @param Info  Pointer to structure to receive graphics info for hypervisor
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
GraphicsPrepareHandoff(
    OUT QUANTAVIRT_GRAPHICS_INFO *Info
    )
{
    if (!gGraphicsInitialized) {
        return EFI_NOT_READY;
    }

    if (Info == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    /* Copy current graphics info */
    CopyMem(Info, &gGraphicsInfo, sizeof(QUANTAVIRT_GRAPHICS_INFO));

    /* Clear GOP protocol pointer (won't be valid after ExitBootServices) */
    Info->GopProtocol = NULL;

    return EFI_SUCCESS;
}

/**
 * Print graphics mode information to console
 */
VOID
EFIAPI
GraphicsPrintInfo(
    VOID
    )
{
    if (!gGraphicsInitialized) {
        Print(L"Graphics: Not initialized\n");
        return;
    }

    Print(L"Graphics Output Protocol Information:\n");
    Print(L"  Resolution:    %d x %d\n",
          gGraphicsInfo.HorizontalResolution,
          gGraphicsInfo.VerticalResolution);
    Print(L"  Pixels/Line:   %d\n", gGraphicsInfo.PixelsPerScanLine);
    Print(L"  Pixel Format:  %d\n", gGraphicsInfo.PixelFormat);
    Print(L"  FB Base:       0x%lX\n", gGraphicsInfo.FrameBufferBase);
    Print(L"  FB Size:       0x%lX (%d KB)\n",
          gGraphicsInfo.FrameBufferSize,
          gGraphicsInfo.FrameBufferSize / 1024);
    Print(L"  Current Mode:  %d / %d\n",
          gGraphicsInfo.CurrentMode,
          gGraphicsInfo.MaxMode);
}

/**
 * List all available graphics modes
 */
VOID
EFIAPI
GraphicsListModes(
    VOID
    )
{
    EFI_STATUS Status;
    UINT32 ModeIndex;
    EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
    UINTN SizeOfInfo;

    if (!gGraphicsInitialized || gGop == NULL) {
        Print(L"Graphics: Not initialized\n");
        return;
    }

    Print(L"Available Graphics Modes:\n");

    for (ModeIndex = 0; ModeIndex < gGraphicsInfo.MaxMode; ModeIndex++) {
        Status = gGop->QueryMode(gGop, ModeIndex, &SizeOfInfo, &Info);
        if (EFI_ERROR(Status)) {
            continue;
        }

        Print(L"  Mode %2d: %4d x %4d  Format=%d%s\n",
              ModeIndex,
              Info->HorizontalResolution,
              Info->VerticalResolution,
              Info->PixelFormat,
              (ModeIndex == gGraphicsInfo.CurrentMode) ? L" *" : L"");
    }
}

#endif /* QUANTAVIRT_UEFI_BUILD */

/* End of graphics.c */
