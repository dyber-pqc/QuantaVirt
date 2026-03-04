; ============================================================================
; QuantaVirt Hypervisor - Stage 1 Bootloader (MBR)
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ============================================================================
; This is the Master Boot Record (MBR) - first 512 bytes loaded by BIOS
; at address 0x7C00. It loads Stage 2 from disk and transfers control.
; ============================================================================

[BITS 16]
[ORG 0x7C00]

; Constants
STAGE2_LOAD_ADDR    equ 0x7E00      ; Load stage2 right after stage1
STAGE2_SECTORS      equ 32          ; Number of sectors to load (16KB)
STAGE2_START_SECTOR equ 1           ; LBA sector number for stage2

; ============================================================================
; Entry Point
; ============================================================================
_start:
    ; Setup segments
    cli                             ; Disable interrupts
    xor     ax, ax
    mov     ds, ax
    mov     es, ax
    mov     ss, ax
    mov     sp, 0x7C00              ; Stack grows down from 0x7C00
    sti                             ; Re-enable interrupts

    ; Save boot drive number (passed by BIOS in DL)
    mov     [boot_drive], dl

    ; Print boot message
    mov     si, msg_booting
    call    print_string

    ; Load Stage 2 from disk
    call    load_stage2
    jc      .disk_error

    ; Print success message
    mov     si, msg_loaded
    call    print_string

    ; Jump to Stage 2
    mov     dl, [boot_drive]        ; Pass boot drive to stage2
    jmp     STAGE2_LOAD_ADDR

.disk_error:
    mov     si, msg_disk_error
    call    print_string
    jmp     halt

; ============================================================================
; load_stage2 - Load Stage 2 bootloader from disk using LBA
; Returns: CF set on error
; ============================================================================
load_stage2:
    ; Try LBA first (INT 13h AH=42h)
    mov     ah, 0x41                ; Check extensions present
    mov     bx, 0x55AA
    mov     dl, [boot_drive]
    int     0x13
    jc      .try_chs                ; Extensions not supported, try CHS
    cmp     bx, 0xAA55
    jne     .try_chs

    ; LBA read using DAP (Disk Address Packet)
    mov     si, dap
    mov     ah, 0x42
    mov     dl, [boot_drive]
    int     0x13
    ret

.try_chs:
    ; Fallback to CHS read (INT 13h AH=02h)
    mov     ax, STAGE2_LOAD_ADDR >> 4
    mov     es, ax
    xor     bx, bx                  ; ES:BX = destination

    mov     ah, 0x02                ; Read sectors
    mov     al, STAGE2_SECTORS      ; Number of sectors
    mov     ch, 0                   ; Cylinder 0
    mov     cl, 2                   ; Sector 2 (1-indexed, sector 1 is MBR)
    mov     dh, 0                   ; Head 0
    mov     dl, [boot_drive]
    int     0x13
    ret

; ============================================================================
; print_string - Print null-terminated string
; Input: SI = pointer to string
; ============================================================================
print_string:
    pusha
    mov     ah, 0x0E                ; BIOS teletype
.loop:
    lodsb
    test    al, al
    jz      .done
    int     0x10
    jmp     .loop
.done:
    popa
    ret

; ============================================================================
; halt - Halt the CPU
; ============================================================================
halt:
    cli
    hlt
    jmp     halt

; ============================================================================
; Data Section
; ============================================================================
boot_drive:     db 0

msg_booting:    db "QuantaVirt Stage1...", 0x0D, 0x0A, 0
msg_loaded:     db "Stage2 loaded", 0x0D, 0x0A, 0
msg_disk_error: db "Disk error!", 0x0D, 0x0A, 0

; Disk Address Packet for LBA read
align 4
dap:
    db  0x10                        ; Size of DAP (16 bytes)
    db  0                           ; Reserved
    dw  STAGE2_SECTORS              ; Number of sectors to read
    dw  0                           ; Offset (0x0000)
    dw  STAGE2_LOAD_ADDR >> 4       ; Segment
    dq  STAGE2_START_SECTOR         ; Starting LBA (64-bit)

; ============================================================================
; Boot Signature - Must be at bytes 510-511
; ============================================================================
times 510 - ($ - $$) db 0           ; Pad to 510 bytes
dw 0xAA55                           ; Boot signature
