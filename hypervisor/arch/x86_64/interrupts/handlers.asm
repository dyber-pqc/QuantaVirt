; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
; Copyright (c) 2024 Dyber, Inc.
;
; QuantaVirt - Low-level interrupt/exception handler stubs (x86_64)
; Saves full register state, calls C dispatcher, restores and iretq.

BITS 64
SECTION .text

; External C handler
extern idt_common_handler

; ---------------------------------------------------------------------------
; Macros for ISR stubs
; ---------------------------------------------------------------------------

; ISR with no hardware error code - push dummy 0
%macro ISR_NOERR 1
global isr_stub_%1
isr_stub_%1:
    push    0
    push    %1
    jmp     isr_common
%endmacro

; ISR with hardware error code already on stack
%macro ISR_ERR 1
global isr_stub_%1
isr_stub_%1:
    push    %1
    jmp     isr_common
%endmacro

; ---------------------------------------------------------------------------
; Exception stubs (vectors 0-31)
; ---------------------------------------------------------------------------
ISR_NOERR 0    ; #DE Divide Error
ISR_NOERR 1    ; #DB Debug
ISR_NOERR 2    ; #NMI Non-Maskable Interrupt
ISR_NOERR 3    ; #BP Breakpoint
ISR_NOERR 4    ; #OF Overflow
ISR_NOERR 5    ; #BR Bound Range Exceeded
ISR_NOERR 6    ; #UD Invalid Opcode
ISR_NOERR 7    ; #NM Device Not Available
ISR_ERR   8    ; #DF Double Fault
ISR_NOERR 9    ; Coprocessor Segment Overrun
ISR_ERR   10   ; #TS Invalid TSS
ISR_ERR   11   ; #NP Segment Not Present
ISR_ERR   12   ; #SS Stack-Segment Fault
ISR_ERR   13   ; #GP General Protection
ISR_ERR   14   ; #PF Page Fault
ISR_NOERR 15   ; Reserved
ISR_NOERR 16   ; #MF x87 FPU Error
ISR_ERR   17   ; #AC Alignment Check
ISR_NOERR 18   ; #MC Machine Check
ISR_NOERR 19   ; #XM SIMD Exception
ISR_NOERR 20   ; #VE Virtualization Exception
ISR_ERR   21   ; #CP Control Protection
ISR_NOERR 22   ; Reserved
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28   ; #HV Hypervisor Injection
ISR_ERR   29   ; #VC VMM Communication
ISR_ERR   30   ; #SX Security Exception
ISR_NOERR 31   ; Reserved

; Hardware IRQ stubs (vectors 32-47)
%assign i 32
%rep 16
ISR_NOERR i
%assign i i+1
%endrep

; Hypervisor IPI vectors (48-63)
%assign i 48
%rep 16
ISR_NOERR i
%assign i i+1
%endrep

; MSI / dynamic vectors (64-255)
%assign i 64
%rep 192
ISR_NOERR i
%assign i i+1
%endrep

; ---------------------------------------------------------------------------
; Common handler
; ---------------------------------------------------------------------------
; Stack on entry: [SS][RSP][RFLAGS][CS][RIP][error_code][vector]
;
; We build interrupt_frame_t:
;   { r15-r8, rbp, rdi, rsi, rdx, rcx, rbx, rax,
;     vector, error_code, rip, cs, rflags, rsp, ss }

isr_common:
    ; Save general-purpose registers
    push    rax
    push    rbx
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    push    rbp
    push    r8
    push    r9
    push    r10
    push    r11
    push    r12
    push    r13
    push    r14
    push    r15

    ; Save data segments
    mov     ax, ds
    push    rax

    ; Load kernel data segment
    mov     ax, 0x10
    mov     ds, ax
    mov     es, ax

    ; First arg = pointer to interrupt frame
    mov     rdi, rsp

    ; Align stack to 16 bytes (SysV ABI)
    mov     rbp, rsp
    and     rsp, ~0xF

    ; Call C handler
    call    idt_common_handler

    ; Restore stack
    mov     rsp, rbp

    ; Restore data segments
    pop     rax
    mov     ds, ax
    mov     es, ax

    ; Restore general-purpose registers
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rbp
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rbx
    pop     rax

    ; Remove vector and error code
    add     rsp, 16

    iretq

; ---------------------------------------------------------------------------
; ISR stub table - array of 256 function pointers for C IDT setup
; ---------------------------------------------------------------------------
SECTION .data
global isr_stub_table
isr_stub_table:
%assign i 0
%rep 256
    dq isr_stub_%+i
%assign i i+1
%endrep
