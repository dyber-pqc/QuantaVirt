; ============================================================================
; QuantaVirt Hypervisor - Protected Mode Transition
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ============================================================================
; This module handles the transition from 16-bit real mode to 32-bit
; protected mode. Protected mode is a stepping stone to 64-bit long mode.
;
; Steps to enter protected mode:
;   1. Disable interrupts (CLI)
;   2. Enable A20 line (already done in a20.asm)
;   3. Load GDT with valid descriptors
;   4. Set PE (Protection Enable) bit in CR0
;   5. Far jump to flush prefetch queue and load CS
;   6. Setup segment registers with GDT selectors
; ============================================================================

[BITS 16]

; ============================================================================
; enter_protected_mode - Switch from real mode to 32-bit protected mode
; Does not return - jumps to protected_mode_main
; ============================================================================
enter_protected_mode:
    ; Disable interrupts - critical section
    cli

    ; Load the Global Descriptor Table
    lgdt    [gdt32_descriptor]

    ; Set PE (Protection Enable) bit in CR0
    mov     eax, cr0
    or      eax, 1                  ; Set bit 0 (PE)
    mov     cr0, eax

    ; Far jump to load CS with 32-bit code selector and flush pipeline
    ; This jump MUST be immediately after setting CR0.PE
    jmp     GDT_CODE32:protected_mode_main

; ============================================================================
; 32-bit Protected Mode Code
; ============================================================================
[BITS 32]

; ============================================================================
; protected_mode_main - Entry point for 32-bit protected mode
; ============================================================================
protected_mode_main:
    ; Load data segment selectors
    mov     ax, GDT_DATA32
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    ; Setup protected mode stack
    mov     esp, 0x9FC00            ; Stack just below EBDA (Extended BIOS Data Area)

    ; Clear direction flag
    cld

    ; Print message to VGA text mode
    mov     esi, pm_msg_entered
    mov     edi, 0xB8000            ; VGA text buffer
    mov     ah, 0x0A                ; Light green on black
    call    pm_print_string

    ; Check for CPUID support (needed for long mode detection)
    call    pm_check_cpuid
    test    eax, eax
    jz      .no_cpuid

    ; Check for long mode support
    call    pm_check_long_mode
    test    eax, eax
    jz      .no_long_mode

    ; Print success message
    mov     esi, pm_msg_long_mode_ok
    mov     edi, 0xB80A0            ; Second line
    mov     ah, 0x0A
    call    pm_print_string

    ; Proceed to long mode setup
    jmp     setup_long_mode

.no_cpuid:
    mov     esi, pm_msg_no_cpuid
    mov     edi, 0xB80A0
    mov     ah, 0x0C                ; Light red
    call    pm_print_string
    jmp     pm_halt

.no_long_mode:
    mov     esi, pm_msg_no_long_mode
    mov     edi, 0xB80A0
    mov     ah, 0x0C                ; Light red
    call    pm_print_string
    jmp     pm_halt

; ============================================================================
; pm_check_cpuid - Check if CPUID instruction is supported
; Returns: EAX = 1 if supported, 0 if not
; ============================================================================
pm_check_cpuid:
    ; Try to flip ID bit (bit 21) in EFLAGS
    pushfd
    pop     eax
    mov     ecx, eax                ; Save original EFLAGS

    xor     eax, (1 << 21)          ; Flip ID bit
    push    eax
    popfd

    pushfd
    pop     eax

    push    ecx                     ; Restore original EFLAGS
    popfd

    xor     eax, ecx                ; Compare - if ID bit changed, CPUID supported
    shr     eax, 21                 ; Move result to bit 0
    and     eax, 1
    ret

; ============================================================================
; pm_check_long_mode - Check if CPU supports 64-bit long mode
; Returns: EAX = 1 if supported, 0 if not
; ============================================================================
pm_check_long_mode:
    ; Check for extended CPUID functions
    mov     eax, 0x80000000
    cpuid
    cmp     eax, 0x80000001         ; Need at least this function
    jb      .not_supported

    ; Check for long mode bit
    mov     eax, 0x80000001
    cpuid
    test    edx, (1 << 29)          ; Long Mode bit (LM)
    jz      .not_supported

    mov     eax, 1
    ret

.not_supported:
    xor     eax, eax
    ret

; ============================================================================
; pm_print_string - Print string to VGA text mode
; Input: ESI = string pointer, EDI = VGA buffer offset, AH = attribute
; ============================================================================
pm_print_string:
    push    eax
    push    edi
    push    esi

.loop:
    lodsb                           ; Load byte from ESI
    test    al, al                  ; Check for null terminator
    jz      .done
    stosw                           ; Store char + attribute to EDI
    jmp     .loop

.done:
    pop     esi
    pop     edi
    pop     eax
    ret

; ============================================================================
; pm_clear_screen - Clear VGA text mode screen
; ============================================================================
pm_clear_screen:
    push    eax
    push    ecx
    push    edi

    mov     edi, 0xB8000
    mov     ecx, 80 * 25            ; 80 columns x 25 rows
    mov     ax, 0x0720              ; Space with gray on black
    rep     stosw

    pop     edi
    pop     ecx
    pop     eax
    ret

; ============================================================================
; pm_halt - Halt the processor in protected mode
; ============================================================================
pm_halt:
    cli
.loop:
    hlt
    jmp     .loop

; ============================================================================
; Data Section
; ============================================================================
pm_msg_entered:      db "Protected mode entered", 0
pm_msg_long_mode_ok: db "Long mode supported - proceeding", 0
pm_msg_no_cpuid:     db "ERROR: CPUID not supported", 0
pm_msg_no_long_mode: db "ERROR: 64-bit mode not supported", 0
