; ============================================================================
; QuantaVirt Hypervisor - Long Mode (64-bit) Transition
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ============================================================================
; This module handles the transition from 32-bit protected mode to 64-bit
; long mode. This is required for the hypervisor to use modern CPU features.
;
; Steps to enter long mode:
;   1. Disable paging (if enabled)
;   2. Setup 4-level page tables (PML4 -> PDPT -> PD -> PT)
;   3. Enable PAE (Physical Address Extension)
;   4. Load CR3 with PML4 address
;   5. Enable long mode in EFER MSR
;   6. Enable paging
;   7. Far jump to 64-bit code segment
; ============================================================================

[BITS 32]

; ============================================================================
; Constants
; ============================================================================
PAGE_PRESENT    equ (1 << 0)
PAGE_WRITABLE   equ (1 << 1)
PAGE_USER       equ (1 << 2)
PAGE_SIZE_2MB   equ (1 << 7)        ; For 2MB huge pages

; MSR addresses
MSR_EFER        equ 0xC0000080
EFER_LME        equ (1 << 8)        ; Long Mode Enable
EFER_LMA        equ (1 << 10)       ; Long Mode Active

; CR0 bits
CR0_PG          equ (1 << 31)       ; Paging
CR0_PE          equ (1 << 0)        ; Protection Enable

; CR4 bits
CR4_PAE         equ (1 << 5)        ; Physical Address Extension
CR4_PGE         equ (1 << 7)        ; Page Global Enable

; Page table base addresses (identity mapped in first 16KB above 4KB)
PML4_BASE       equ 0x1000          ; Page Map Level 4
PDPT_BASE       equ 0x2000          ; Page Directory Pointer Table
PD_BASE         equ 0x3000          ; Page Directory
PT_BASE         equ 0x4000          ; Page Table (optional for 4KB pages)

KERNEL_LOAD_ADDR equ 0x100000       ; 1MB - where kernel is loaded

; ============================================================================
; setup_long_mode - Setup paging and enter 64-bit long mode
; Called from protected_mode.asm
; ============================================================================
setup_long_mode:
    ; Print status
    mov     esi, lm_msg_setup
    mov     edi, 0xB8140            ; Line 2
    mov     ah, 0x0E                ; Yellow
    call    pm_print_string

    ; Step 1: Disable paging (should already be disabled)
    mov     eax, cr0
    and     eax, ~CR0_PG
    mov     cr0, eax

    ; Step 2: Clear page table memory
    call    clear_page_tables

    ; Step 3: Setup identity-mapped page tables
    call    setup_page_tables

    ; Step 4: Load CR3 with PML4 base address
    mov     eax, PML4_BASE
    mov     cr3, eax

    ; Step 5: Enable PAE in CR4
    mov     eax, cr4
    or      eax, CR4_PAE
    mov     cr4, eax

    ; Step 6: Enable long mode in EFER MSR
    mov     ecx, MSR_EFER
    rdmsr
    or      eax, EFER_LME
    wrmsr

    ; Step 7: Enable paging (this activates long mode)
    mov     eax, cr0
    or      eax, CR0_PG
    mov     cr0, eax

    ; Step 8: Load 64-bit GDT
    lgdt    [gdt64_descriptor]

    ; Step 9: Far jump to 64-bit code segment
    jmp     GDT_CODE64:long_mode_entry

; ============================================================================
; clear_page_tables - Zero out page table memory
; ============================================================================
clear_page_tables:
    push    eax
    push    ecx
    push    edi

    ; Clear 4 pages (16KB) starting at PML4_BASE
    mov     edi, PML4_BASE
    xor     eax, eax
    mov     ecx, 4096               ; 4 pages * 4096 / 4 = 4096 dwords
    rep     stosd

    pop     edi
    pop     ecx
    pop     eax
    ret

; ============================================================================
; setup_page_tables - Create identity-mapped page tables for first 4GB
; Uses 2MB huge pages for simplicity
; ============================================================================
setup_page_tables:
    push    eax
    push    ebx
    push    ecx
    push    edi

    ; ----- PML4 (Page Map Level 4) -----
    ; Entry 0: Points to PDPT
    mov     edi, PML4_BASE
    mov     eax, PDPT_BASE | PAGE_PRESENT | PAGE_WRITABLE
    mov     [edi], eax

    ; ----- PDPT (Page Directory Pointer Table) -----
    ; Entry 0-3: Point to Page Directories (4GB coverage)
    mov     edi, PDPT_BASE
    mov     eax, PD_BASE | PAGE_PRESENT | PAGE_WRITABLE
    mov     [edi], eax              ; Entry 0 -> First 1GB

    ; For additional GB, we'd add more PDPT entries
    ; For simplicity, we just map first 1GB with 2MB pages

    ; ----- PD (Page Directory) -----
    ; 512 entries * 2MB = 1GB
    ; Each entry is a 2MB huge page (no PT needed)
    mov     edi, PD_BASE
    mov     eax, PAGE_PRESENT | PAGE_WRITABLE | PAGE_SIZE_2MB
    mov     ecx, 512                ; 512 entries for 1GB

.pd_loop:
    mov     [edi], eax
    add     eax, 0x200000           ; Next 2MB
    add     edi, 8                  ; Next entry (8 bytes in long mode)
    loop    .pd_loop

    pop     edi
    pop     ecx
    pop     ebx
    pop     eax
    ret

; ============================================================================
; 32-bit Data Section (for messages used before entering long mode)
; ============================================================================
lm_msg_setup:     db "Setting up long mode...", 0

; ============================================================================
; 64-bit Long Mode Code
; ============================================================================
[BITS 64]

; ============================================================================
; long_mode_entry - Entry point for 64-bit long mode
; ============================================================================
long_mode_entry:
    ; Load 64-bit data segments
    mov     ax, GDT_DATA64
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    ; Setup 64-bit stack
    mov     rsp, 0x9FC00

    ; Clear screen and print welcome message
    call    lm_clear_screen
    
    mov     rdi, 0xB8000
    mov     rsi, lm_msg_welcome
    mov     ah, 0x0F                ; White on black
    call    lm_print_string

    ; Print second line
    mov     rdi, 0xB80A0            ; Line 2
    mov     rsi, lm_msg_ready
    mov     ah, 0x0A                ; Light green
    call    lm_print_string

    ; Jump to kernel at 1MB
    ; The kernel should be loaded there by stage2
    mov     rax, KERNEL_LOAD_ADDR
    
    ; Check if kernel signature is present (optional safety check)
    cmp     dword [rax], 0x544E5651 ; "QVNT" magic
    jne     .no_kernel

    ; Pass boot info to kernel in registers
    mov     rdi, boot_info          ; Pointer to boot info structure
    mov     rsi, PML4_BASE          ; Page table base
    mov     rdx, memory_map         ; Memory map
    movzx   rcx, word [memory_map_entries] ; Number of entries

    ; Jump to kernel entry point (at offset 8 in kernel header)
    mov     rax, KERNEL_LOAD_ADDR
    mov     rax, [rax + 8]
    jmp     rax

.no_kernel:
    mov     rdi, 0xB8140            ; Line 2
    mov     rsi, lm_msg_no_kernel
    mov     ah, 0x0C                ; Light red
    call    lm_print_string
    jmp     lm_halt

; ============================================================================
; lm_print_string - Print string in 64-bit mode
; Input: RDI = VGA buffer address, RSI = string, AH = attribute
; ============================================================================
lm_print_string:
    push    rax
    push    rdi
    push    rsi

.loop:
    lodsb                           ; Load byte from RSI
    test    al, al
    jz      .done
    stosw                           ; Store char + attr to RDI
    jmp     .loop

.done:
    pop     rsi
    pop     rdi
    pop     rax
    ret

; ============================================================================
; lm_clear_screen - Clear screen in 64-bit mode
; ============================================================================
lm_clear_screen:
    push    rax
    push    rcx
    push    rdi

    mov     rdi, 0xB8000
    mov     rcx, 80 * 25
    mov     ax, 0x0F20              ; White space
    rep     stosw

    pop     rdi
    pop     rcx
    pop     rax
    ret

; ============================================================================
; lm_halt - Halt in 64-bit mode
; ============================================================================
lm_halt:
    cli
.loop:
    hlt
    jmp     .loop

; ============================================================================
; 64-bit Data Section
; ============================================================================
lm_msg_welcome:   db "QuantaVirt Hypervisor - 64-bit Long Mode Active", 0
lm_msg_ready:     db "Ready to load kernel...", 0
lm_msg_no_kernel: db "ERROR: Kernel not found at 0x100000", 0

; ============================================================================
; Boot Information Structure (passed to kernel)
; ============================================================================
align 16
boot_info:
    .magic:         dd 0x51564254   ; "QVBT" - QuantaVirt Boot
    .version:       dd 1
    .memory_map:    dq memory_map
    .memory_entries:dq 0            ; Filled by stage2
    .pml4_base:     dq PML4_BASE
    .kernel_base:   dq KERNEL_LOAD_ADDR
    .bootloader:    dq stage2_start
    .reserved:      times 8 dq 0
boot_info_end:

; ============================================================================
; End of long_mode.asm - Return to known state for any following code
; ============================================================================
