; ============================================================================
; QuantaVirt Hypervisor - Multiboot2 Entry Point
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ============================================================================
; Entry point when loaded by a Multiboot2-compliant bootloader (e.g., GRUB2).
; The bootloader leaves us in 32-bit protected mode with:
;   - EAX = Multiboot2 magic (0x36D76289)
;   - EBX = Physical address of Multiboot2 information structure
;   - CS  = 32-bit read/execute code segment (4GB flat)
;   - DS/ES/FS/GS/SS = 32-bit read/write data segment (4GB flat)
;   - A20 enabled
;   - Paging disabled
;   - Interrupts disabled
; ============================================================================

[BITS 32]

; ============================================================================
; External Symbols
; ============================================================================
extern parse_multiboot2_info        ; From info_parser.c
extern kernel_main                  ; From kernel
extern pqc_boot_measure_image       ; From pqc_boot_verify.c

; Linker-provided symbols
extern __bss_start
extern __bss_end
extern __stack_top
extern __kernel_start
extern __kernel_end

; ============================================================================
; Global Symbols
; ============================================================================
global multiboot2_entry
global _start
global multiboot2_magic
global multiboot2_info

; ============================================================================
; Constants
; ============================================================================
MULTIBOOT1_BOOTLOADER_MAGIC equ 0x2BADB002
MULTIBOOT2_BOOTLOADER_MAGIC equ 0x36D76289

; VGA text mode
VGA_BUFFER      equ 0xB8000
VGA_WHITE_RED   equ 0x4F
VGA_WHITE_GREEN equ 0x2F
VGA_WHITE_BLACK equ 0x0F

; CR0 bits
CR0_PE          equ (1 << 0)        ; Protection Enable
CR0_PG          equ (1 << 31)       ; Paging

; CR4 bits
CR4_PAE         equ (1 << 5)        ; Physical Address Extension

; EFER MSR
MSR_EFER        equ 0xC0000080
EFER_LME        equ (1 << 8)        ; Long Mode Enable

; GDT selectors
GDT_CODE64_SEL  equ 0x08
GDT_DATA64_SEL  equ 0x10

; ============================================================================
; Multiboot2 Entry Point (32-bit)
; ============================================================================
section .text

_start:
multiboot2_entry:
    ; Disable interrupts (should already be disabled)
    cli

    ; Keep the Multiboot magic (EBP) and info pointer (EBX) in registers
    ; until BSS is cleared. Nothing here may write .data: secure boot hashes
    ; .data as loaded, from pqc_boot_measure_image() below.
    mov     ebp, eax

    ; Setup a known good stack in high memory (above 1MB)
    mov     esp, stack32_top
    
    ; Check for Multiboot2 magic
    cmp     eax, MULTIBOOT2_BOOTLOADER_MAGIC
    je      .magic_ok
    ; Check for Multiboot1 magic (QEMU -kernel uses MB1)
    cmp     eax, MULTIBOOT1_BOOTLOADER_MAGIC
    je      .magic_ok
    jmp     .not_multiboot

.magic_ok:
    ; Display boot message on VGA
    mov     edi, VGA_BUFFER
    mov     esi, msg_boot
    mov     ah, VGA_WHITE_GREEN
.print_boot:
    lodsb
    test    al, al
    jz      .print_done
    stosw
    jmp     .print_boot
.print_done:

    ; Clear BSS section
    mov     edi, __bss_start
    mov     ecx, __bss_end
    sub     ecx, edi
    xor     eax, eax
    shr     ecx, 2                  ; Divide by 4 (clear dwords)
    rep     stosd
    
    ; Store the multiboot magic and info pointer (in .bss)
    mov     [multiboot2_magic], ebp
    mov     [multiboot2_info], ebx
    
    ; Check for long mode support
    call    check_long_mode
    test    eax, eax
    jz      .no_long_mode
    
    ; Display entering long mode message
    mov     edi, VGA_BUFFER + 160   ; Second line
    mov     esi, msg_longmode
    mov     ah, VGA_WHITE_BLACK
.print_lm:
    lodsb
    test    al, al
    jz      .print_lm_done
    stosw
    jmp     .print_lm
.print_lm_done:

    ; Setup identity-mapped page tables
    call    setup_page_tables
    
    ; Load page table root into CR3
    mov     eax, pml4_table
    mov     cr3, eax
    
    ; Enable PAE in CR4
    mov     eax, cr4
    or      eax, CR4_PAE
    mov     cr4, eax
    
    ; Enable long mode in EFER MSR
    mov     ecx, MSR_EFER
    rdmsr
    or      eax, EFER_LME
    wrmsr
    
    ; Enable paging (this activates long mode)
    mov     eax, cr0
    or      eax, CR0_PG
    mov     cr0, eax
    
    ; Load 64-bit GDT
    lgdt    [gdt64_ptr]
    
    ; Far jump to 64-bit code segment
    ; This clears the instruction pipeline and loads CS with 64-bit selector
    jmp     GDT_CODE64_SEL:long_mode_start

.not_multiboot:
    mov     edi, VGA_BUFFER
    mov     esi, msg_no_mb
    mov     ah, VGA_WHITE_RED
.err1:
    lodsb
    test    al, al
    jz      .halt
    stosw
    jmp     .err1

.no_long_mode:
    mov     edi, VGA_BUFFER + 160
    mov     esi, msg_no_lm
    mov     ah, VGA_WHITE_RED
.err2:
    lodsb
    test    al, al
    jz      .halt
    stosw
    jmp     .err2

.halt:
    cli
    hlt
    jmp     .halt

; ============================================================================
; check_long_mode - Check if CPU supports 64-bit long mode
; Returns: EAX = 1 if supported, 0 if not
; ============================================================================
check_long_mode:
    ; Check CPUID availability by flipping ID bit in EFLAGS
    pushfd
    pop     eax
    mov     ecx, eax
    xor     eax, (1 << 21)          ; Flip ID bit
    push    eax
    popfd
    pushfd
    pop     eax
    push    ecx                     ; Restore original EFLAGS
    popfd
    xor     eax, ecx
    jz      .no_cpuid               ; CPUID not supported
    
    ; Check for extended CPUID functions
    mov     eax, 0x80000000
    cpuid
    cmp     eax, 0x80000001
    jb      .no_long_mode
    
    ; Check long mode bit in extended features
    mov     eax, 0x80000001
    cpuid
    test    edx, (1 << 29)          ; LM bit
    jz      .no_long_mode
    
    mov     eax, 1
    ret

.no_cpuid:
.no_long_mode:
    xor     eax, eax
    ret

; ============================================================================
; setup_page_tables - Setup 4-level page tables for long mode
; Identity maps first 2GB + 3-4GB range using 2MB pages
; The 3-4GB range is needed for APIC MMIO (0xFEC00000, 0xFEE00000)
; ============================================================================
setup_page_tables:
    push    eax
    push    ecx
    push    edi

    ; Clear all page table memory (20KB total = 5 page tables)
    mov     edi, pml4_table
    xor     eax, eax
    mov     ecx, 5120               ; 20KB / 4 = 5120 dwords
    rep     stosd

    ; PML4[0] -> PDPT (Present + Writable)
    mov     eax, pdpt_table
    or      eax, 0x03               ; Present + Writable
    mov     [pml4_table], eax

    ; PDPT[0] -> PD (Present + Writable)
    mov     eax, pd_table
    or      eax, 0x03               ; Present + Writable
    mov     [pdpt_table], eax

    ; PDPT[1] -> PD2 for second GB (Present + Writable)
    mov     eax, pd_table2
    or      eax, 0x03
    mov     [pdpt_table + 8], eax

    ; PDPT[3] -> PD3 for fourth GB (3-4GB, APIC MMIO region)
    mov     eax, pd_table3
    or      eax, 0x03
    mov     [pdpt_table + 24], eax

    ; Setup PD entries for first 1GB (512 x 2MB pages)
    mov     edi, pd_table
    mov     eax, 0x83               ; Present + Writable + 2MB page (PS bit)
    mov     ecx, 512
.pd_loop1:
    mov     [edi], eax
    mov     dword [edi + 4], 0      ; High 32 bits = 0
    add     eax, 0x200000           ; Next 2MB
    add     edi, 8
    dec     ecx
    jnz     .pd_loop1

    ; Setup PD2 entries for second 1GB
    mov     edi, pd_table2
    mov     eax, 0x40000083         ; 1GB offset + Present + Writable + 2MB
    mov     ecx, 512
.pd_loop2:
    mov     [edi], eax
    mov     dword [edi + 4], 0
    add     eax, 0x200000
    add     edi, 8
    dec     ecx
    jnz     .pd_loop2

    ; Setup PD3 entries for fourth GB (3-4GB)
    ; Maps 0xC0000000 - 0xFFFFFFFF (covers APIC at 0xFEE00000, IOAPIC at 0xFEC00000)
    mov     edi, pd_table3
    mov     eax, 0xC0000083         ; 3GB offset + Present + Writable + 2MB
    mov     ecx, 512
.pd_loop3:
    mov     [edi], eax
    mov     dword [edi + 4], 0
    add     eax, 0x200000
    add     edi, 8
    dec     ecx
    jnz     .pd_loop3

    pop     edi
    pop     ecx
    pop     eax
    ret

; ============================================================================
; 64-bit Long Mode Code
; ============================================================================
[BITS 64]

long_mode_start:
    ; Reload data segment registers with 64-bit data selector
    mov     ax, GDT_DATA64_SEL
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    ; Setup 64-bit stack
    mov     rsp, __stack_top

    ; Enable SSE/SSE2 (required - GCC uses SSE for optimized memory ops)
    ; Clear CR0.EM (bit 2), set CR0.MP (bit 1)
    mov     rax, cr0
    and     ax, 0xFFFB              ; Clear EM (bit 2) - don't trap FPU/SSE
    or      ax, 0x0002              ; Set MP (bit 1) - monitor coprocessor
    mov     cr0, rax
    ; Set CR4.OSFXSR (bit 9) + CR4.OSXMMEXCPT (bit 10)
    mov     rax, cr4
    or      ax, (1 << 9) | (1 << 10)
    mov     cr4, rax

    ; Clear the screen
    mov     rdi, VGA_BUFFER
    mov     rax, 0x0F200F200F200F20 ; White space characters
    mov     rcx, 500                ; 80*25*2 / 8 = 500 qwords
    rep     stosq
    
    ; Display success message
    mov     rdi, VGA_BUFFER
    mov     rsi, msg_success
    mov     ah, 0x0A                ; Light green on black
.print64:
    lodsb
    test    al, al
    jz      .print64_done
    stosw
    jmp     .print64
.print64_done:

    ; Display second line
    mov     rdi, VGA_BUFFER + 160
    mov     rsi, msg_ready
    mov     ah, 0x0F                ; White on black
.print64_2:
    lodsb
    test    al, al
    jz      .print64_2_done
    stosw
    jmp     .print64_2
.print64_2_done:

    ; Secure boot: hash the hypervisor image (code, .rodata, .data) while
    ; .data is still exactly as the bootloader loaded it. Must be the first
    ; C call. pqc_verify_boot() checks this hash against the signed manifest.
    call    pqc_boot_measure_image

    ; Only parse multiboot2 info if booted via MB2
    mov     edi, [rel multiboot2_magic]
    cmp     edi, MULTIBOOT2_BOOTLOADER_MAGIC
    jne     .skip_mb2_parse

    ; Parse multiboot2 info structure
    ; RDI = magic (1st argument)
    ; RSI = info pointer (2nd argument)
    mov     rsi, 0
    mov     esi, [rel multiboot2_info]
    call    parse_multiboot2_info

.skip_mb2_parse:
    ; Call kernel main
    ; RDI = multiboot magic (1st argument, MB1 or MB2)
    ; RSI = multiboot info pointer (2nd argument)
    mov     edi, [rel multiboot2_magic]
    mov     rsi, 0
    mov     esi, [rel multiboot2_info]
    call    kernel_main
    
    ; Should never return, but halt if it does
.halt64:
    cli
    hlt
    jmp     .halt64

; ============================================================================
; Data Sections
; ============================================================================

section .data

; Nothing in .data may be written before pqc_boot_measure_image() runs (see
; _start): the multiboot values live in .bss, and the GDT below has its
; accessed bits preset so the CPU does not set them when loading segments.

; 64-bit GDT
align 16
gdt64:
    ; Null descriptor (0x00)
    dq 0x0000000000000000

    ; 64-bit Code segment (0x08)
    ; Base=0, Limit=0 (ignored in 64-bit)
    ; Access: Present, Ring 0, Code, Exec/Read, Accessed
    ; Flags: Long mode (L=1, D=0)
    dq 0x00209B0000000000

    ; 64-bit Data segment (0x10)
    ; Base=0, Limit=0
    ; Access: Present, Ring 0, Data, Read/Write, Accessed
    dq 0x0000930000000000
gdt64_end:

; GDT pointer (works in both 32 and 64-bit mode)
gdt64_ptr:
    dw gdt64_end - gdt64 - 1        ; Limit (size - 1)
    dd gdt64                        ; Base address (32-bit in protected mode)
    dd 0                            ; Padding for 64-bit

; ============================================================================
; Read-only Data
; ============================================================================
section .rodata

msg_boot:       db "QuantaVirt: Multiboot2 entry", 0
msg_longmode:   db "QuantaVirt: Entering 64-bit long mode...", 0
msg_no_mb:      db "ERROR: Not Multiboot boot!", 0
msg_no_lm:      db "ERROR: CPU lacks 64-bit support!", 0
msg_success:    db "QuantaVirt Hypervisor v1.0.0 - 64-bit Mode Active", 0
msg_ready:      db "System initialized. Ready.", 0

; ============================================================================
; BSS Section - Page Tables and Stacks
; ============================================================================
section .bss

; 32-bit boot stack (8KB)
align 16
stack32:
    resb 8192
stack32_top:

; Page tables - must be 4KB aligned
; Using BSS so they're automatically zeroed and in our known memory space
align 4096
pml4_table:
    resb 4096                       ; Page Map Level 4

align 4096
pdpt_table:
    resb 4096                       ; Page Directory Pointer Table

align 4096
pd_table:
    resb 4096                       ; Page Directory (first 1GB)

align 4096
pd_table2:
    resb 4096                       ; Page Directory (second 1GB)

align 4096
pd_table3:
    resb 4096                       ; Page Directory (fourth 1GB: 3-4GB, APIC MMIO)

; Multiboot magic and info pointer, stored after BSS is cleared (kept out of
; .data, which must stay as loaded until pqc_boot_measure_image() runs)
multiboot2_magic:   resd 1
multiboot2_info:    resd 1

; ============================================================================
; Note Section - Prevent executable stack warning
; ============================================================================
section .note.GNU-stack noalloc noexec nowrite progbits
