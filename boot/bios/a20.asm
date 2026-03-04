; ============================================================================
; QuantaVirt Hypervisor - A20 Line Enablement
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ============================================================================
; The A20 line is the 21st address line. On older systems, it was disabled
; by default for 8086 compatibility, limiting addressable memory to 1MB.
; We must enable it to access memory above 1MB.
;
; This module tries multiple methods:
;   1. BIOS INT 15h (most compatible)
;   2. Keyboard controller (8042)
;   3. Fast A20 gate (Port 0x92)
; ============================================================================

[BITS 16]

; ============================================================================
; enable_a20 - Enable the A20 address line
; Returns: CF clear on success, CF set on failure
; ============================================================================
enable_a20:
    call    check_a20
    jnz     .already_enabled

    ; Method 1: BIOS INT 15h
    call    enable_a20_bios
    call    check_a20
    jnz     .success

    ; Method 2: Keyboard Controller
    call    enable_a20_keyboard
    call    check_a20
    jnz     .success

    ; Method 3: Fast A20 Gate
    call    enable_a20_fast
    call    check_a20
    jnz     .success

    ; All methods failed
    stc
    ret

.already_enabled:
.success:
    clc
    ret

; ============================================================================
; check_a20 - Test if A20 line is enabled
; Returns: ZF clear if enabled, ZF set if disabled
; ============================================================================
check_a20:
    pushf
    push    ds
    push    es
    push    di
    push    si

    cli

    ; Set ES:DI to 0000:0500 and DS:SI to FFFF:0510
    ; If A20 is disabled, FFFF:0510 wraps to 0000:0500
    xor     ax, ax
    mov     es, ax
    mov     di, 0x0500

    mov     ax, 0xFFFF
    mov     ds, ax
    mov     si, 0x0510

    ; Save original values
    mov     al, [es:di]
    push    ax
    mov     al, [ds:si]
    push    ax

    ; Write different values
    mov     byte [es:di], 0x00
    mov     byte [ds:si], 0xFF

    ; Check if they're the same (would mean A20 disabled = wraparound)
    cmp     byte [es:di], 0xFF

    ; Restore original values
    pop     ax
    mov     [ds:si], al
    pop     ax
    mov     [es:di], al

    ; Result: ZF set if equal (A20 disabled), ZF clear if different (A20 enabled)
    ; We want ZF clear = enabled, so we need to invert
    mov     ax, 0
    je      .disabled
    mov     ax, 1
.disabled:
    
    pop     si
    pop     di
    pop     es
    pop     ds
    popf

    test    ax, ax                  ; Set ZF based on result
    ret

; ============================================================================
; enable_a20_bios - Enable A20 via BIOS INT 15h
; ============================================================================
enable_a20_bios:
    mov     ax, 0x2401              ; Enable A20
    int     0x15
    ret

; ============================================================================
; enable_a20_keyboard - Enable A20 via keyboard controller (8042)
; ============================================================================
enable_a20_keyboard:
    cli

    ; Disable keyboard
    call    .wait_input
    mov     al, 0xAD                ; Disable keyboard command
    out     0x64, al

    ; Read output port
    call    .wait_input
    mov     al, 0xD0                ; Read output port command
    out     0x64, al

    call    .wait_output
    in      al, 0x60                ; Read output port data
    push    ax

    ; Write output port
    call    .wait_input
    mov     al, 0xD1                ; Write output port command
    out     0x64, al

    call    .wait_input
    pop     ax
    or      al, 0x02                ; Set A20 bit
    out     0x60, al                ; Write modified value

    ; Re-enable keyboard
    call    .wait_input
    mov     al, 0xAE                ; Enable keyboard command
    out     0x64, al

    call    .wait_input
    sti
    ret

.wait_input:
    ; Wait until keyboard controller input buffer is empty
    in      al, 0x64
    test    al, 0x02
    jnz     .wait_input
    ret

.wait_output:
    ; Wait until keyboard controller output buffer is full
    in      al, 0x64
    test    al, 0x01
    jz      .wait_output
    ret

; ============================================================================
; enable_a20_fast - Enable A20 via Fast A20 Gate (Port 0x92)
; Note: This method is not supported on all systems
; ============================================================================
enable_a20_fast:
    in      al, 0x92
    test    al, 0x02                ; Check if A20 already enabled
    jnz     .done
    
    or      al, 0x02                ; Enable A20
    and     al, 0xFE                ; Make sure bit 0 is clear (avoid reset)
    out     0x92, al

.done:
    ret
