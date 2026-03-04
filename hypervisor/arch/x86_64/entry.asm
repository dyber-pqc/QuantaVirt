; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
;
; QuantaVirt Hypervisor - x86_64 Entry Point
;
; Copyright (c) 2024 Dyber, Inc.
;
; Entry point from the bootloader. Sets up the initial environment for the
; hypervisor kernel: loads a GDT, configures segment registers, clears BSS,
; enables SSE/AVX, sets up the initial stack, and transfers control to the
; C entry point (quantavirt_main).
;
; Expected state on entry:
;   - CPU is already in 64-bit long mode (bootloader handed off in long mode)
;   - RDI contains pointer to boot_info_t structure
;   - Paging is enabled with identity mapping
;   - Interrupts are disabled

BITS 64

; ===========================================================================
; External Symbols
; ===========================================================================

extern quantavirt_main          ; C entry point: int quantavirt_main(boot_info_t *)

extern _bss_start               ; Linker-provided BSS boundaries
extern _bss_end

; ===========================================================================
; Constants
; ===========================================================================

KERNEL_STACK_SIZE   equ 0x4000  ; 16 KiB initial boot stack
KERNEL_CS           equ 0x08    ; GDT code segment selector
KERNEL_DS           equ 0x10    ; GDT data segment selector

; CR0 bits
CR0_MP              equ (1 << 1)
CR0_EM              equ (1 << 2)
CR0_NE              equ (1 << 5)

; CR4 bits
CR4_OSFXSR          equ (1 << 9)
CR4_OSXMMEXCPT      equ (1 << 10)
CR4_OSXSAVE         equ (1 << 18)

; ===========================================================================
; .text Section
; ===========================================================================

section .text
global _start

; ---------------------------------------------------------------------------
; _start - Hypervisor entry point
;
; @rdi: Pointer to boot_info_t from bootloader
; ---------------------------------------------------------------------------
_start:
    ; Disable interrupts (should already be disabled, but be safe)
    cli

    ; Save boot_info pointer (RDI is first argument per System V ABI)
    mov     rbp, rdi

    ; -----------------------------------------------------------------------
    ; Load our own GDT
    ; -----------------------------------------------------------------------
    lgdt    [rel gdt_pointer]

    ; Reload code segment via far return
    push    KERNEL_CS
    lea     rax, [rel .reload_cs]
    push    rax
    retfq

.reload_cs:
    ; Reload data segment registers
    mov     ax, KERNEL_DS
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    ; -----------------------------------------------------------------------
    ; Set up initial stack
    ; -----------------------------------------------------------------------
    lea     rsp, [rel boot_stack_top]

    ; -----------------------------------------------------------------------
    ; Clear BSS
    ; -----------------------------------------------------------------------
    lea     rdi, [rel _bss_start]
    lea     rcx, [rel _bss_end]
    sub     rcx, rdi
    shr     rcx, 3                  ; Convert bytes to qwords
    xor     rax, rax
    rep     stosq

    ; -----------------------------------------------------------------------
    ; Enable SSE (required for 64-bit ABI)
    ; -----------------------------------------------------------------------
    mov     rax, cr0
    and     ax, ~CR0_EM             ; Clear EM (Emulation)
    or      ax, CR0_MP              ; Set MP (Monitor Coprocessor)
    or      ax, CR0_NE              ; Set NE (Numeric Error)
    mov     cr0, rax

    mov     rax, cr4
    or      eax, CR4_OSFXSR        ; Enable FXSAVE/FXRSTOR
    or      eax, CR4_OSXMMEXCPT    ; Enable SSE exceptions
    mov     cr4, rax

    ; -----------------------------------------------------------------------
    ; Enable AVX if supported (via XSAVE)
    ; -----------------------------------------------------------------------
    ; Check CPUID for XSAVE support (CPUID.01H:ECX.XSAVE[bit 26])
    mov     eax, 1
    cpuid
    bt      ecx, 26
    jnc     .no_avx

    ; Enable OSXSAVE in CR4
    mov     rax, cr4
    or      eax, CR4_OSXSAVE
    mov     cr4, rax

    ; Enable SSE state (bit 1) and AVX state (bit 2) in XCR0
    xor     ecx, ecx               ; XCR0
    xgetbv
    or      eax, 0x7               ; Bits 0 (x87), 1 (SSE), 2 (AVX)
    xsetbv

.no_avx:
    ; -----------------------------------------------------------------------
    ; Call C entry point
    ; -----------------------------------------------------------------------
    ; Restore boot_info pointer as first argument
    mov     rdi, rbp

    ; Align stack to 16 bytes (System V ABI requirement)
    and     rsp, ~0xF

    call    quantavirt_main

    ; -----------------------------------------------------------------------
    ; Halt loop (should never return from quantavirt_main)
    ; -----------------------------------------------------------------------
.halt_loop:
    cli
    hlt
    jmp     .halt_loop

; ===========================================================================
; .data Section - GDT
; ===========================================================================

section .data
align 16

; ---------------------------------------------------------------------------
; Global Descriptor Table
;
; Entry 0: Null descriptor (required)
; Entry 1: 64-bit kernel code segment (0x08)
; Entry 2: 64-bit kernel data segment (0x10)
; ---------------------------------------------------------------------------
gdt_start:

; Null descriptor
.null_desc:
    dq 0x0000000000000000

; 64-bit Code Segment: base=0, limit=0, L=1, D=0, P=1, DPL=0, type=0xA
;   Byte 5: 0x9A = P(1) DPL(00) S(1) Type(1010) = present, code, exec/read
;   Byte 6: 0xA0 = G(0) D(0) L(1) AVL(0) Limit[19:16](0000) = 64-bit mode
.code64_desc:
    dw 0x0000               ; Limit [15:0]
    dw 0x0000               ; Base [15:0]
    db 0x00                 ; Base [23:16]
    db 0x9A                 ; Access: Present, Ring 0, Code, Exec/Read
    db 0xA0                 ; Flags: Long mode
    db 0x00                 ; Base [31:24]

; 64-bit Data Segment: base=0, limit=0, P=1, DPL=0, type=0x2
;   Byte 5: 0x92 = P(1) DPL(00) S(1) Type(0010) = present, data, read/write
;   Byte 6: 0x00 = no special flags needed for data in 64-bit
.data64_desc:
    dw 0x0000               ; Limit [15:0]
    dw 0x0000               ; Base [15:0]
    db 0x00                 ; Base [23:16]
    db 0x92                 ; Access: Present, Ring 0, Data, Read/Write
    db 0x00                 ; Flags
    db 0x00                 ; Base [31:24]

gdt_end:

; GDT pointer structure for LGDT
gdt_pointer:
    dw gdt_end - gdt_start - 1     ; Limit (size - 1)
    dq gdt_start                    ; Base address

; ===========================================================================
; .bss Section - Boot Stack
; ===========================================================================

section .bss
align 16

boot_stack_bottom:
    resb KERNEL_STACK_SIZE
boot_stack_top:
