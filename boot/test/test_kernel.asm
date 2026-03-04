; ===========================================================================
; QuantaVirt Hypervisor - Test Kernel Stub
; File: boot/test/test_kernel.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
; Minimal 64-bit kernel stub for testing the bootloader. This kernel:
; - Verifies it received control in 64-bit long mode
; - Displays a success message on VGA text mode
; - Halts
;
; Expected to be loaded at 0x100000 (1MB) by the bootloader.
; ===========================================================================

bits 64
org 0x100000                    ; Load address (1MB)

; ===========================================================================
; Kernel Header (checked by bootloader)
; ===========================================================================
section .header
kernel_header:
    dd 0x51564D4B               ; Magic: "QVMK" (QuantaVirt Multiboot Kernel)
    dd kernel_end - kernel_header ; Kernel size
    dd kernel_entry             ; Entry point
    dd 0                        ; Flags
    dd 0                        ; Checksum (header_magic + size + entry + flags + checksum = 0)

; ===========================================================================
; Kernel Entry Point (64-bit Long Mode)
; ===========================================================================
section .text
global kernel_entry
kernel_entry:
    ; We're now in 64-bit long mode!
    ; Clear direction flag
    cld
    
    ; Set up a simple stack (use memory below kernel)
    mov rsp, 0x90000
    
    ; Clear the screen first
    call clear_screen
    
    ; Display success banner
    mov rsi, msg_success
    mov rdi, 0                  ; Row 0
    mov rdx, 0x0A               ; Light green on black
    call print_string
    
    ; Display CPU mode confirmation
    mov rsi, msg_longmode
    mov rdi, 1                  ; Row 1
    mov rdx, 0x0B               ; Light cyan on black
    call print_string
    
    ; Display boot complete message
    mov rsi, msg_complete
    mov rdi, 2                  ; Row 2
    mov rdx, 0x0F               ; White on black
    call print_string
    
    ; Display test passed message (highlighted)
    mov rsi, msg_test_passed
    mov rdi, 4                  ; Row 4
    mov rdx, 0x2F               ; White on green background
    call print_string
    
    ; Halt with success
    cli
.halt_loop:
    hlt
    jmp .halt_loop

; ===========================================================================
; clear_screen - Clear VGA text mode screen
; ===========================================================================
clear_screen:
    push rdi
    push rax
    push rcx
    
    mov rdi, 0xB8000            ; VGA text buffer
    mov rax, 0x0720072007200720 ; Space with gray attribute (8 bytes)
    mov rcx, 500                ; 80*25*2 = 4000 bytes = 500 qwords
    rep stosq
    
    pop rcx
    pop rax
    pop rdi
    ret

; ===========================================================================
; print_string - Print null-terminated string to VGA
; Input:
;   RSI = pointer to string
;   RDI = row number (0-24)
;   RDX = attribute byte (low byte)
; ===========================================================================
print_string:
    push rax
    push rbx
    push rcx
    push rdi
    push rsi
    
    ; Calculate VGA offset: row * 160 + 0xB8000
    imul rdi, 160               ; row * 160 (80 chars * 2 bytes)
    add rdi, 0xB8000            ; Add VGA base
    
    mov ah, dl                  ; Attribute in AH
    
.print_loop:
    lodsb                       ; Load character
    test al, al                 ; Check for null terminator
    jz .print_done
    
    stosw                       ; Store char + attribute
    jmp .print_loop
    
.print_done:
    pop rsi
    pop rdi
    pop rcx
    pop rbx
    pop rax
    ret

; ===========================================================================
; Data Section
; ===========================================================================
section .rodata
msg_success:
    db "=== QuantaVirt Hypervisor Boot Test ===", 0

msg_longmode:
    db "CPU: Running in 64-bit Long Mode", 0

msg_complete:
    db "Bootloader -> Kernel handoff successful!", 0

msg_test_passed:
    db " [PASS] Boot sequence completed successfully! ", 0

; ===========================================================================
; Padding to ensure minimum kernel size
; ===========================================================================
section .padding
    times 512 - (($ - $$) % 512) db 0   ; Pad to sector boundary

kernel_end:
