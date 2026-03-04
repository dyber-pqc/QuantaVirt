; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
;
; QuantaVirt Hypervisor - AP (Application Processor) Startup Trampoline
;
; Copyright (c) 2024 Dyber, Inc.
;
; This code is copied to AP_TRAMPOLINE_ADDR (0x8000) by the BSP before
; sending INIT-SIPI-SIPI. Each AP wakes in 16-bit real mode at the
; trampoline address and must transition through:
;
;   Real mode (16-bit) -> Protected mode (32-bit) -> Long mode (64-bit)
;
; The BSP patches ap_page_table and ap_stack_ptr before issuing the SIPI.
;
; All data references use absolute addresses (TRAMP_BASE + offset) to be
; correct after the trampoline is copied from its link address to 0x8000.
;
; Reference: Intel SDM Volume 3A, Chapter 8 - Multiple-Processor Management

; ===========================================================================
; External Symbols
; ===========================================================================

extern smp_ap_entry             ; C entry point for APs

; ===========================================================================
; Constants
; ===========================================================================

KERNEL_CS64         equ 0x08    ; 64-bit code segment in final GDT
KERNEL_DS64         equ 0x10    ; 64-bit data segment in final GDT

; Physical address where trampoline is copied (must be below 1MB, page-aligned)
TRAMP_BASE          equ 0x8000

; CR0 bits
CR0_PE              equ (1 << 0)    ; Protected Mode Enable
CR0_PG              equ (1 << 31)   ; Paging Enable

; CR4 bits
CR4_PAE             equ (1 << 5)    ; Physical Address Extension
CR4_OSFXSR          equ (1 << 9)    ; FXSAVE/FXRSTOR support
CR4_OSXMMEXCPT      equ (1 << 10)   ; SSE exception support

; EFER MSR
MSR_EFER            equ 0xC0000080
EFER_LME            equ (1 << 8)    ; Long Mode Enable
EFER_NXE            equ (1 << 11)   ; No-Execute Enable

; Trampoline GDT selectors (local, temporary)
TRAMP_CS32          equ 0x08    ; 32-bit code segment
TRAMP_DS32          equ 0x10    ; 32-bit data segment
TRAMP_CS64          equ 0x18    ; 64-bit code segment (temporary)

; ===========================================================================
; Helper macros for computing absolute addresses at runtime
; ===========================================================================

; Compute the absolute physical address of a symbol within the trampoline
%define TADDR(sym) (TRAMP_BASE + ((sym) - ap_trampoline_start))

; ===========================================================================
; 16-bit Real Mode Section
;
; AP wakes here after SIPI. CS:IP = (TRAMP_BASE >> 4):0000
; ===========================================================================

section .trampoline progbits alloc exec nowrite
global ap_trampoline_start
global ap_trampoline_end

BITS 16

ap_trampoline_start:
    cli
    cld

    ; Set up real-mode segments: DS=0 for flat addressing below 1MB
    xor     ax, ax
    mov     ds, ax
    mov     es, ax
    mov     ss, ax

    ; Load the trampoline GDT using absolute address (DS=0, flat)
    lgdt    [TADDR(tramp_gdt_pointer)]

    ; Enable Protected Mode (set CR0.PE)
    mov     eax, cr0
    or      al, CR0_PE
    mov     cr0, eax

    ; Far jump to flush prefetch queue and enter 32-bit protected mode
    jmp     TRAMP_CS32:TADDR(.protected_mode)

; ===========================================================================
; 32-bit Protected Mode
; ===========================================================================

BITS 32

.protected_mode:
    ; Set up 32-bit data segments (flat 4GB segments)
    mov     ax, TRAMP_DS32
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    ; -----------------------------------------------------------------------
    ; Enable PAE (required for long mode)
    ; -----------------------------------------------------------------------
    mov     eax, cr4
    or      eax, CR4_PAE
    mov     cr4, eax

    ; -----------------------------------------------------------------------
    ; Load page table base from BSP-provided variable (absolute address)
    ; -----------------------------------------------------------------------
    mov     eax, [TADDR(ap_page_table)]
    mov     cr3, eax

    ; -----------------------------------------------------------------------
    ; Enable Long Mode via EFER MSR
    ; -----------------------------------------------------------------------
    mov     ecx, MSR_EFER
    rdmsr
    or      eax, EFER_LME | EFER_NXE
    wrmsr

    ; -----------------------------------------------------------------------
    ; Enable Paging (CR0.PG) -- this activates long mode
    ; -----------------------------------------------------------------------
    mov     eax, cr0
    or      eax, CR0_PG
    mov     cr0, eax

    ; Far jump to 64-bit code segment (absolute address)
    jmp     TRAMP_CS64:TADDR(.long_mode)

; ===========================================================================
; 64-bit Long Mode
; ===========================================================================

BITS 64

.long_mode:
    ; -----------------------------------------------------------------------
    ; Load the kernel's 64-bit data segments
    ; -----------------------------------------------------------------------
    mov     ax, KERNEL_DS64
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    ; -----------------------------------------------------------------------
    ; Enable SSE (required for System V ABI in 64-bit mode)
    ; -----------------------------------------------------------------------
    mov     rax, cr0
    and     ax, 0xFFFB              ; Clear CR0.EM
    or      ax, 0x2                 ; Set CR0.MP
    mov     cr0, rax

    mov     rax, cr4
    or      eax, CR4_OSFXSR | CR4_OSXMMEXCPT
    mov     cr4, rax

    ; -----------------------------------------------------------------------
    ; Load per-AP stack pointer (set by BSP before SIPI)
    ; Use absolute address (identity mapped)
    ; -----------------------------------------------------------------------
    mov     rsp, [TADDR(ap_stack_ptr)]

    ; Align stack to 16 bytes
    and     rsp, ~0xF

    ; -----------------------------------------------------------------------
    ; Jump to C entry point
    ; -----------------------------------------------------------------------
    ; smp_ap_entry reads its CPU ID from a global variable
    xor     rdi, rdi
    mov     rax, smp_ap_entry
    call    rax

    ; Should never return; halt if it does
.ap_halt:
    cli
    hlt
    jmp     .ap_halt

; ===========================================================================
; Trampoline Data
; ===========================================================================

align 8

; Page table base address -- BSP writes PML4 physical address here
global ap_page_table
ap_page_table:
    dd 0x00000000               ; 32-bit physical address of PML4

; Stack pointer -- BSP writes per-AP stack top here
global ap_stack_ptr
ap_stack_ptr:
    dq 0x0000000000000000       ; 64-bit virtual address of AP stack top

; ---------------------------------------------------------------------------
; Trampoline GDT (temporary, used only during mode transitions)
; ---------------------------------------------------------------------------
align 16
tramp_gdt_start:

; Entry 0: Null descriptor
    dq 0x0000000000000000

; Entry 1 (0x08): 32-bit code segment
;   Base=0, Limit=0xFFFFF, G=1, D=1, L=0, P=1, DPL=0, Type=0xA
    dw 0xFFFF               ; Limit [15:0]
    dw 0x0000               ; Base [15:0]
    db 0x00                 ; Base [23:16]
    db 0x9A                 ; Access: Present, Ring 0, Code, Exec/Read
    db 0xCF                 ; Flags: 4K granularity, 32-bit
    db 0x00                 ; Base [31:24]

; Entry 2 (0x10): 32-bit data segment
;   Base=0, Limit=0xFFFFF, G=1, D=1, P=1, DPL=0, Type=0x2
    dw 0xFFFF               ; Limit [15:0]
    dw 0x0000               ; Base [15:0]
    db 0x00                 ; Base [23:16]
    db 0x92                 ; Access: Present, Ring 0, Data, Read/Write
    db 0xCF                 ; Flags: 4K granularity, 32-bit
    db 0x00                 ; Base [31:24]

; Entry 3 (0x18): 64-bit code segment (temporary for transition)
    dw 0x0000               ; Limit [15:0]
    dw 0x0000               ; Base [15:0]
    db 0x00                 ; Base [23:16]
    db 0x9A                 ; Access: Present, Ring 0, Code, Exec/Read
    db 0xA0                 ; Flags: Long mode
    db 0x00                 ; Base [31:24]

tramp_gdt_end:

tramp_gdt_pointer:
    dw tramp_gdt_end - tramp_gdt_start - 1     ; GDT limit
    dd TADDR(tramp_gdt_start)                   ; GDT base (absolute)

ap_trampoline_end:

section .note.GNU-stack noalloc noexec nowrite progbits
