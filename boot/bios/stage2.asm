; ============================================================================
; QuantaVirt Hypervisor - Stage 2 Bootloader
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ============================================================================
; Stage 2 bootloader - Loaded by Stage 1 at 0x7E00
; Responsibilities:
;   - Enable A20 line
;   - Detect available memory
;   - Setup GDT for protected mode
;   - Switch to protected mode
;   - Switch to long mode (64-bit)
;   - Load and jump to hypervisor kernel
; ============================================================================

[BITS 16]
[ORG 0x7E00]

; Constants
KERNEL_LOAD_ADDR    equ 0x100000    ; Load kernel at 1MB
KERNEL_SECTORS      equ 256         ; 128KB kernel
KERNEL_START_SECTOR equ 33          ; After stage1 (1) + stage2 (32)

; ============================================================================
; Entry Point (16-bit Real Mode)
; ============================================================================
stage2_start:
    ; Segments already set by stage1
    mov     [boot_drive], dl        ; Save boot drive

    ; Print stage2 banner
    mov     si, msg_stage2
    call    print_string_rm

    ; Step 1: Enable A20 line
    call    enable_a20
    jc      .a20_error
    mov     si, msg_a20_ok
    call    print_string_rm

    ; Step 2: Detect memory map
    call    detect_memory
    mov     si, msg_mem_ok
    call    print_string_rm

    ; Step 3: Load kernel to high memory (need unreal mode or protected mode)
    call    enter_unreal_mode
    call    load_kernel
    jc      .load_error
    mov     si, msg_kernel_ok
    call    print_string_rm

    ; Step 4: Setup GDT and IDT
    call    setup_gdt
    mov     si, msg_gdt_ok
    call    print_string_rm

    ; Step 5: Enter protected mode then long mode
    mov     si, msg_entering_pm
    call    print_string_rm

    cli                             ; Disable interrupts
    lgdt    [gdt_descriptor]        ; Load GDT

    ; Enable protected mode (set PE bit in CR0)
    mov     eax, cr0
    or      eax, 1
    mov     cr0, eax

    ; Far jump to flush pipeline and load CS with 32-bit code segment
    jmp     0x08:protected_mode_entry

.a20_error:
    mov     si, msg_a20_fail
    call    print_string_rm
    jmp     halt_rm

.load_error:
    mov     si, msg_load_fail
    call    print_string_rm
    jmp     halt_rm

; ============================================================================
; 16-bit Real Mode Functions (must be defined BEFORE includes)
; ============================================================================

; ============================================================================
; detect_memory - Get memory map using INT 15h E820
; ============================================================================
detect_memory:
    push    ax
    push    bx
    push    cx
    push    dx
    push    di
    push    bp

    mov     di, memory_map          ; ES:DI = buffer for entries
    xor     ebx, ebx                ; Continuation value (0 = start)
    xor     bp, bp                  ; Entry counter

.loop:
    mov     eax, 0xE820             ; Function code
    mov     ecx, 24                 ; Size of entry (24 bytes)
    mov     edx, 0x534D4150         ; "SMAP" signature
    int     0x15

    jc      .done                   ; CF set = error or done
    cmp     eax, 0x534D4150         ; Check signature returned
    jne     .done

    ; Valid entry
    inc     bp                      ; Increment entry count
    add     di, 24                  ; Move to next entry

    test    ebx, ebx                ; EBX = 0 means last entry
    jz      .done
    jmp     .loop

.done:
    mov     [memory_map_entries], bp

    pop     bp
    pop     di
    pop     dx
    pop     cx
    pop     bx
    pop     ax
    ret

; ============================================================================
; enter_unreal_mode - Enable access to memory above 1MB in real mode
; ============================================================================
enter_unreal_mode:
    push    ax
    push    bx
    push    ds
    push    es

    lgdt    [gdt_descriptor]

    ; Enter protected mode briefly
    mov     eax, cr0
    or      al, 1
    mov     cr0, eax

    ; Load data segment with 4GB limit
    mov     bx, 0x10                ; Data segment selector
    mov     ds, bx
    mov     es, bx

    ; Back to real mode
    and     al, 0xFE
    mov     cr0, eax

    pop     es
    pop     ds
    pop     bx
    pop     ax
    ret

; ============================================================================
; load_kernel - Load kernel to high memory using unreal mode
; ============================================================================
load_kernel:
    ; For now, we'll load to a buffer and copy
    ; In practice, you'd use BIOS INT 13h with unreal mode addressing
    
    mov     ah, 0x42                ; Extended read
    mov     dl, [boot_drive]
    mov     si, kernel_dap
    int     0x13
    ret

; ============================================================================
; setup_gdt - Prepare the Global Descriptor Table
; ============================================================================
setup_gdt:
    ; GDT is already defined statically below
    ret

; ============================================================================
; print_string_rm - Print string in real mode
; ============================================================================
print_string_rm:
    push    ax
    push    si
    mov     ah, 0x0E
.loop:
    lodsb
    test    al, al
    jz      .done
    int     0x10
    jmp     .loop
.done:
    pop     si
    pop     ax
    ret

; ============================================================================
; halt_rm - Halt in real mode
; ============================================================================
halt_rm:
    cli
    hlt
    jmp     halt_rm

; ============================================================================
; 16-bit Data Section (defined before includes to ensure BITS 16 context)
; ============================================================================
boot_drive:         db 0
memory_map_entries: dw 0

msg_stage2:     db "QuantaVirt Stage2 Bootloader", 0x0D, 0x0A, 0
msg_a20_ok:     db "  [OK] A20 line enabled", 0x0D, 0x0A, 0
msg_a20_fail:   db "  [FAIL] A20 line", 0x0D, 0x0A, 0
msg_mem_ok:     db "  [OK] Memory detected", 0x0D, 0x0A, 0
msg_kernel_ok:  db "  [OK] Kernel loaded", 0x0D, 0x0A, 0
msg_load_fail:  db "  [FAIL] Kernel load", 0x0D, 0x0A, 0
msg_gdt_ok:     db "  [OK] GDT configured", 0x0D, 0x0A, 0
msg_entering_pm:db "  Entering protected mode...", 0x0D, 0x0A, 0

; Kernel DAP
align 4
kernel_dap:
    db  0x10                        ; Size
    db  0                           ; Reserved
    dw  KERNEL_SECTORS              ; Sectors
    dd  0x00010000                  ; Buffer (segment:offset = 1000:0000)
    dq  KERNEL_START_SECTOR         ; LBA

; Memory map buffer (E820)
align 16
memory_map:
    times 24 * 32 db 0              ; Space for 32 entries

; GDT for protected and long mode
align 16
gdt_start:
    ; Null descriptor (required)
    dq 0x0000000000000000

    ; 32-bit Code segment (0x08)
    dw 0xFFFF                       ; Limit (low)
    dw 0x0000                       ; Base (low)
    db 0x00                         ; Base (middle)
    db 10011010b                    ; Access: Present, Ring 0, Code, Exec/Read
    db 11001111b                    ; Flags: 4KB granularity, 32-bit
    db 0x00                         ; Base (high)

    ; 32-bit Data segment (0x10)
    dw 0xFFFF                       ; Limit (low)
    dw 0x0000                       ; Base (low)
    db 0x00                         ; Base (middle)
    db 10010010b                    ; Access: Present, Ring 0, Data, Read/Write
    db 11001111b                    ; Flags: 4KB granularity, 32-bit
    db 0x00                         ; Base (high)

    ; 64-bit Code segment (0x18)
    dw 0x0000                       ; Limit (ignored in long mode)
    dw 0x0000                       ; Base (low)
    db 0x00                         ; Base (middle)
    db 10011010b                    ; Access: Present, Ring 0, Code, Exec/Read
    db 00100000b                    ; Flags: Long mode
    db 0x00                         ; Base (high)

    ; 64-bit Data segment (0x20)
    dw 0x0000                       ; Limit (ignored in long mode)
    dw 0x0000                       ; Base (low)
    db 0x00                         ; Base (middle)
    db 10010010b                    ; Access: Present, Ring 0, Data, Read/Write
    db 00000000b                    ; Flags
    db 0x00                         ; Base (high)
gdt_end:

gdt_descriptor:
    dw gdt_end - gdt_start - 1      ; Size
    dd gdt_start                    ; Address

; ============================================================================
; Include other assembly modules
; NOTE: These includes change BITS mode - all 16-bit code must be above!
; ============================================================================
%include "a20.asm"
%include "gdt.asm"
%include "protected_mode.asm"
%include "long_mode.asm"

; ============================================================================
; 32-bit Protected Mode Code (comes after includes since PM code is in includes)
; ============================================================================
[BITS 32]
protected_mode_entry:
    ; Setup segment registers for protected mode
    mov     ax, 0x10                ; Data segment selector
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax
    mov     esp, 0x90000            ; Stack at 576KB

    ; Check for long mode support (defined in protected_mode.asm)
    call    pm_check_long_mode
    test    eax, eax
    jz      .no_long_mode

    ; Proceed to long mode setup (defined in long_mode.asm)
    ; This function handles paging, EFER, and jumps to long_mode_entry
    jmp     setup_long_mode

.no_long_mode:
    ; Print error to VGA text mode
    mov     edi, 0xB8000
    mov     eax, 0x4F4E4F4F         ; "NO" in red on white
    mov     [edi], eax
    mov     eax, 0x4F204F4C         ; "L "
    mov     [edi+4], eax
    mov     eax, 0x4F4E4F4F         ; "ON"
    mov     [edi+8], eax
    mov     eax, 0x4F214F47         ; "G!"
    mov     [edi+12], eax
.halt32:
    cli
    hlt
    jmp     .halt32
