; ============================================================================
; QuantaVirt Hypervisor - Global Descriptor Table (GDT)
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ============================================================================
; The GDT defines memory segments for protected and long mode operation.
; In long mode, segmentation is mostly disabled, but we still need valid
; code and data segment descriptors.
;
; Segment Selectors (offset into GDT):
;   0x00 - Null descriptor (required)
;   0x08 - 32-bit Code segment (Ring 0)
;   0x10 - 32-bit Data segment (Ring 0)
;   0x18 - 64-bit Code segment (Ring 0)
;   0x20 - 64-bit Data segment (Ring 0)
;   0x28 - 64-bit Code segment (Ring 3) - User mode
;   0x30 - 64-bit Data segment (Ring 3) - User mode
;   0x38 - TSS descriptor (16 bytes in long mode)
; ============================================================================

[BITS 16]

; ============================================================================
; Segment Selector Constants
; ============================================================================
%define GDT_NULL        0x00
%define GDT_CODE32      0x08
%define GDT_DATA32      0x10
%define GDT_CODE64      0x18
%define GDT_DATA64      0x20
%define GDT_CODE64_USER 0x28
%define GDT_DATA64_USER 0x30
%define GDT_TSS         0x38

; Access byte bits
%define GDT_ACCESS_PRESENT      (1 << 7)
%define GDT_ACCESS_RING0        (0 << 5)
%define GDT_ACCESS_RING3        (3 << 5)
%define GDT_ACCESS_DESCRIPTOR   (1 << 4)    ; Code/Data (not system)
%define GDT_ACCESS_EXECUTABLE   (1 << 3)
%define GDT_ACCESS_DC           (1 << 2)    ; Direction/Conforming
%define GDT_ACCESS_RW           (1 << 1)    ; Readable (code) / Writable (data)
%define GDT_ACCESS_ACCESSED     (1 << 0)

; Flags nibble
%define GDT_FLAG_GRANULARITY    (1 << 3)    ; 4KB blocks
%define GDT_FLAG_SIZE32         (1 << 2)    ; 32-bit protected mode
%define GDT_FLAG_LONG           (1 << 1)    ; 64-bit long mode

; ============================================================================
; GDT Structure Definition
; ============================================================================
; Each GDT entry is 8 bytes:
;   Bits 0-15:   Limit (low 16 bits)
;   Bits 16-31:  Base (low 16 bits)
;   Bits 32-39:  Base (middle 8 bits)
;   Bits 40-47:  Access byte
;   Bits 48-51:  Limit (high 4 bits)
;   Bits 52-55:  Flags
;   Bits 56-63:  Base (high 8 bits)
; ============================================================================

; ============================================================================
; gdt_init - Initialize and load the GDT
; Called from real mode before switching to protected mode
; ============================================================================
gdt_init:
    ; The GDT is already statically defined
    ; Just load the GDT register
    lgdt    [gdt64_descriptor]
    ret

; ============================================================================
; GDT for transition (16-bit code can reference this)
; ============================================================================
align 16
gdt64:
    ; Entry 0x00: Null Descriptor (required by CPU)
    .null:
        dq 0x0000000000000000

    ; Entry 0x08: 32-bit Code Segment (Ring 0)
    ; Used during transition from real mode to long mode
    .code32:
        dw 0xFFFF                   ; Limit 0:15
        dw 0x0000                   ; Base 0:15
        db 0x00                     ; Base 16:23
        db GDT_ACCESS_PRESENT | GDT_ACCESS_RING0 | GDT_ACCESS_DESCRIPTOR | GDT_ACCESS_EXECUTABLE | GDT_ACCESS_RW
        db (GDT_FLAG_GRANULARITY | GDT_FLAG_SIZE32) << 4 | 0x0F  ; Flags + Limit 16:19
        db 0x00                     ; Base 24:31

    ; Entry 0x10: 32-bit Data Segment (Ring 0)
    .data32:
        dw 0xFFFF                   ; Limit 0:15
        dw 0x0000                   ; Base 0:15
        db 0x00                     ; Base 16:23
        db GDT_ACCESS_PRESENT | GDT_ACCESS_RING0 | GDT_ACCESS_DESCRIPTOR | GDT_ACCESS_RW
        db (GDT_FLAG_GRANULARITY | GDT_FLAG_SIZE32) << 4 | 0x0F  ; Flags + Limit 16:19
        db 0x00                     ; Base 24:31

    ; Entry 0x18: 64-bit Code Segment (Ring 0) - Kernel
    .code64:
        dw 0x0000                   ; Limit (ignored in long mode)
        dw 0x0000                   ; Base 0:15
        db 0x00                     ; Base 16:23
        db GDT_ACCESS_PRESENT | GDT_ACCESS_RING0 | GDT_ACCESS_DESCRIPTOR | GDT_ACCESS_EXECUTABLE | GDT_ACCESS_RW
        db (GDT_FLAG_LONG) << 4     ; Flags: Long mode enabled
        db 0x00                     ; Base 24:31

    ; Entry 0x20: 64-bit Data Segment (Ring 0) - Kernel
    .data64:
        dw 0x0000                   ; Limit (ignored in long mode)
        dw 0x0000                   ; Base 0:15
        db 0x00                     ; Base 16:23
        db GDT_ACCESS_PRESENT | GDT_ACCESS_RING0 | GDT_ACCESS_DESCRIPTOR | GDT_ACCESS_RW
        db 0x00                     ; Flags
        db 0x00                     ; Base 24:31

    ; Entry 0x28: 64-bit Code Segment (Ring 3) - User
    .code64_user:
        dw 0x0000                   ; Limit (ignored)
        dw 0x0000                   ; Base 0:15
        db 0x00                     ; Base 16:23
        db GDT_ACCESS_PRESENT | GDT_ACCESS_RING3 | GDT_ACCESS_DESCRIPTOR | GDT_ACCESS_EXECUTABLE | GDT_ACCESS_RW
        db (GDT_FLAG_LONG) << 4     ; Flags: Long mode
        db 0x00                     ; Base 24:31

    ; Entry 0x30: 64-bit Data Segment (Ring 3) - User
    .data64_user:
        dw 0x0000                   ; Limit (ignored)
        dw 0x0000                   ; Base 0:15
        db 0x00                     ; Base 16:23
        db GDT_ACCESS_PRESENT | GDT_ACCESS_RING3 | GDT_ACCESS_DESCRIPTOR | GDT_ACCESS_RW
        db 0x00                     ; Flags
        db 0x00                     ; Base 24:31

    ; Entry 0x38: TSS Descriptor (16 bytes in long mode)
    ; This will be filled in at runtime by the kernel
    .tss:
        dw 0x0067                   ; Limit (size of TSS - 1 = 103)
        dw 0x0000                   ; Base 0:15 (filled at runtime)
        db 0x00                     ; Base 16:23 (filled at runtime)
        db 0x89                     ; Access: Present, Ring 0, TSS (available)
        db 0x00                     ; Flags + Limit 16:19
        db 0x00                     ; Base 24:31 (filled at runtime)
        dd 0x00000000               ; Base 32:63 (filled at runtime)
        dd 0x00000000               ; Reserved

gdt64_end:

; ============================================================================
; GDT Descriptor (pointer to GDT)
; ============================================================================
align 4
gdt64_descriptor:
    dw gdt64_end - gdt64 - 1        ; Size of GDT - 1
    dq gdt64                        ; Address of GDT (64-bit for long mode)

; For 32-bit code that needs to load GDT before long mode
gdt32_descriptor:
    dw gdt64_end - gdt64 - 1        ; Size
    dd gdt64                        ; 32-bit address

; ============================================================================
; TSS Structure (Task State Segment) - For 64-bit mode
; Must be at least 104 bytes (0x68)
; ============================================================================
align 16
tss64:
    dd 0                            ; Reserved
    dq 0                            ; RSP0 - Stack for Ring 0 (filled by kernel)
    dq 0                            ; RSP1 - Stack for Ring 1
    dq 0                            ; RSP2 - Stack for Ring 2
    dq 0                            ; Reserved
    dq 0                            ; IST1 - Interrupt Stack Table 1
    dq 0                            ; IST2
    dq 0                            ; IST3
    dq 0                            ; IST4
    dq 0                            ; IST5
    dq 0                            ; IST6
    dq 0                            ; IST7
    dq 0                            ; Reserved
    dw 0                            ; Reserved
    dw tss64_iomap - tss64          ; I/O Map Base Address
tss64_iomap:
    ; I/O permission bitmap would go here (optional)
    db 0xFF                         ; End of I/O map
tss64_end:

; ============================================================================
; gdt_set_tss - Set TSS base address in GDT (64-bit version)
; This function will be called from 64-bit mode in the kernel
; Input: RDI = TSS base address (64-bit)
; NOTE: Moved to separate section at end of long_mode.asm or kernel
; ============================================================================
; The gdt_set_tss function is implemented in the kernel since it's called
; from 64-bit mode and keeping it here would complicate the bootloader.

; ============================================================================
; End of gdt.asm - stays in 16-bit mode for next include
; ============================================================================
