; ============================================================================
; QuantaVirt Hypervisor - Multiboot2 Header
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ============================================================================
; Multiboot2 header for GRUB2 and other compliant bootloaders.
; This header must be located within the first 32KB of the kernel image
; and must be 8-byte aligned.
;
; Multiboot2 Specification: https://www.gnu.org/software/grub/manual/multiboot2/
; ============================================================================

[BITS 32]

; ============================================================================
; Multiboot2 Constants
; ============================================================================

; Magic numbers
MULTIBOOT2_MAGIC            equ 0xE85250D6      ; Header magic
MULTIBOOT2_BOOTLOADER_MAGIC equ 0x36D76289      ; Bootloader passes this in EAX

; Architecture
MULTIBOOT2_ARCH_I386        equ 0               ; 32-bit protected mode

; Header tag types
MULTIBOOT2_TAG_END                  equ 0
MULTIBOOT2_TAG_INFO_REQUEST         equ 1
MULTIBOOT2_TAG_ADDRESS              equ 2
MULTIBOOT2_TAG_ENTRY_ADDRESS        equ 3
MULTIBOOT2_TAG_FLAGS                equ 4
MULTIBOOT2_TAG_FRAMEBUFFER          equ 5
MULTIBOOT2_TAG_MODULE_ALIGN         equ 6

; Information request types (what we want from bootloader)
; Note: Only request types that GRUB actually supports
MULTIBOOT2_INFO_CMDLINE             equ 1
MULTIBOOT2_INFO_BOOTLOADER          equ 2
MULTIBOOT2_INFO_MODULES             equ 3
MULTIBOOT2_INFO_BASIC_MEMINFO       equ 4
MULTIBOOT2_INFO_MMAP                equ 6
MULTIBOOT2_INFO_FRAMEBUFFER         equ 8
MULTIBOOT2_INFO_ACPI_OLD            equ 14
MULTIBOOT2_INFO_ACPI_NEW            equ 15

; Tag flags
MULTIBOOT2_TAG_OPTIONAL     equ 1

; ============================================================================
; External Symbols (defined in other modules)
; ============================================================================
extern multiboot2_entry             ; Entry point (defined in entry.asm)
extern __kernel_start               ; Kernel start address
extern __kernel_end                 ; Kernel end address
extern __bss_start                  ; BSS section start
extern __bss_end                    ; BSS section end

; ============================================================================
; Global Symbols (exported from this module)
; ============================================================================
global multiboot2_header
global multiboot2_header_end
global verify_multiboot2

; ============================================================================
; External Symbols (defined in entry.asm)
; ============================================================================
extern multiboot2_magic             ; Storage for bootloader magic
extern multiboot2_info              ; Storage for info pointer

; ============================================================================
; Multiboot2 Header Section - MUST BE AT START OF BINARY
; ============================================================================
section .multiboot2 alloc exec write align=8

multiboot2_header:
    ; ----- Fixed header fields -----
    dd MULTIBOOT2_MAGIC             ; Magic number
    dd MULTIBOOT2_ARCH_I386         ; Architecture (i386)
    dd multiboot2_header_end - multiboot2_header    ; Header length
    dd -(MULTIBOOT2_MAGIC + MULTIBOOT2_ARCH_I386 + (multiboot2_header_end - multiboot2_header))  ; Checksum

    ; ----- Information Request Tag -----
    ; Request specific information from the bootloader
    ; NOTE: Only request what GRUB supports!
    align 8
    .tag_info_request:
        dw MULTIBOOT2_TAG_INFO_REQUEST  ; Type
        dw MULTIBOOT2_TAG_OPTIONAL      ; Flags (optional - don't fail if not all available)
        dd .tag_info_request_end - .tag_info_request  ; Size
        ; List of requested information types (GRUB-compatible only)
        dd MULTIBOOT2_INFO_CMDLINE      ; Command line
        dd MULTIBOOT2_INFO_BOOTLOADER   ; Bootloader name
        dd MULTIBOOT2_INFO_BASIC_MEMINFO ; Basic memory info
        dd MULTIBOOT2_INFO_MMAP         ; Memory map
        dd MULTIBOOT2_INFO_FRAMEBUFFER  ; Framebuffer info
        dd MULTIBOOT2_INFO_ACPI_OLD     ; ACPI 1.0 RSDP
        dd MULTIBOOT2_INFO_ACPI_NEW     ; ACPI 2.0+ RSDP
    .tag_info_request_end:

    ; ----- Console Flags Tag -----
    ; Request console support
    align 8
    .tag_flags:
        dw MULTIBOOT2_TAG_FLAGS         ; Type
        dw MULTIBOOT2_TAG_OPTIONAL      ; Flags (optional)
        dd .tag_flags_end - .tag_flags  ; Size
        dd 0x00000003                   ; Console flags:
                                        ; Bit 0: EGA text supported
                                        ; Bit 1: Console required
    .tag_flags_end:

    ; ----- Framebuffer Tag -----
    ; Request a specific framebuffer mode (optional)
    align 8
    .tag_framebuffer:
        dw MULTIBOOT2_TAG_FRAMEBUFFER   ; Type
        dw MULTIBOOT2_TAG_OPTIONAL      ; Flags (optional)
        dd .tag_framebuffer_end - .tag_framebuffer  ; Size
        dd 0                            ; Width (0 = don't care)
        dd 0                            ; Height (0 = don't care)
        dd 0                            ; Depth (0 = don't care, text mode OK)
    .tag_framebuffer_end:

    ; ----- Module Alignment Tag -----
    ; Request page-aligned modules
    align 8
    .tag_module_align:
        dw MULTIBOOT2_TAG_MODULE_ALIGN  ; Type
        dw MULTIBOOT2_TAG_OPTIONAL      ; Flags (optional)
        dd .tag_module_align_end - .tag_module_align  ; Size
    .tag_module_align_end:

    ; ----- End Tag -----
    ; Marks the end of the tag list
    align 8
    .tag_end:
        dw MULTIBOOT2_TAG_END           ; Type
        dw 0                            ; Flags
        dd 8                            ; Size (minimum)
    
multiboot2_header_end:

; ============================================================================
; Note: multiboot2_magic and multiboot2_info are defined in entry.asm
; This module references them via extern declarations above.
; ============================================================================

; ============================================================================
; verify_multiboot2 - Verify we were loaded by a Multiboot2 bootloader
; Input: EAX = magic, EBX = info pointer
; Returns: 0 if valid, non-zero if invalid
; ============================================================================
section .text

verify_multiboot2:
    cmp     eax, MULTIBOOT2_BOOTLOADER_MAGIC
    jne     .invalid
    
    ; Verify info pointer is not null
    test    ebx, ebx
    jz      .invalid
    
    ; Store values for later use
    mov     [multiboot2_magic], eax
    mov     [multiboot2_info], ebx
    
    xor     eax, eax                ; Return 0 (success)
    ret

.invalid:
    mov     eax, 1                  ; Return 1 (failure)
    ret

; ============================================================================
; Multiboot1 Header (for QEMU -kernel support)
; ============================================================================
; QEMU's -kernel flag only supports Multiboot1 (magic 0x1BADB002).
; This header enables direct QEMU booting alongside the MB2 header
; which is used by GRUB2.
; ============================================================================

MULTIBOOT1_MAGIC    equ 0x1BADB002
MULTIBOOT1_FLAGS    equ 0x00000003  ; ALIGN (bit 0) + MEMINFO (bit 1)
MULTIBOOT1_CHECKSUM equ -(MULTIBOOT1_MAGIC + MULTIBOOT1_FLAGS)

section .multiboot alloc exec write align=4

global multiboot1_header

multiboot1_header:
    dd MULTIBOOT1_MAGIC
    dd MULTIBOOT1_FLAGS
    dd MULTIBOOT1_CHECKSUM

; ============================================================================
; Note Section - Prevent executable stack warning
; ============================================================================
section .note.GNU-stack noalloc noexec nowrite progbits
