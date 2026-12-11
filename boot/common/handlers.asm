; ===========================================================================
; QuantaVirt Hypervisor - Interrupt Handler Stubs
; File: boot/common/handlers.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
; Assembly stubs for interrupt and exception handling in x86-64 long mode.
; These stubs save all registers, call the C handler, and restore state.
;
; Exception vectors 0-31 (CPU exceptions):
;   Some push error codes automatically, others need a dummy push.
;
; IRQ vectors 32-47 (hardware interrupts from PIC):
;   Never push error codes, always need dummy push.
;
; The C handler prototype is:
;   void interrupt_handler(interrupt_frame_t *frame);
; ===========================================================================

[BITS 64]

; ===========================================================================
; Mark the stack as non-executable (security best practice)
; This eliminates the linker warning about executable stack
; ===========================================================================

section .note.GNU-stack noalloc noexec nowrite progbits

; ===========================================================================
; External C function
; ===========================================================================

extern interrupt_handler

; ===========================================================================
; Global symbols for all interrupt stubs
; ===========================================================================

; CPU Exception stubs (vectors 0-31)
global isr_stub_0
global isr_stub_1
global isr_stub_2
global isr_stub_3
global isr_stub_4
global isr_stub_5
global isr_stub_6
global isr_stub_7
global isr_stub_8
global isr_stub_9
global isr_stub_10
global isr_stub_11
global isr_stub_12
global isr_stub_13
global isr_stub_14
global isr_stub_15
global isr_stub_16
global isr_stub_17
global isr_stub_18
global isr_stub_19
global isr_stub_20
global isr_stub_21
global isr_stub_22
global isr_stub_23
global isr_stub_24
global isr_stub_25
global isr_stub_26
global isr_stub_27
global isr_stub_28
global isr_stub_29
global isr_stub_30
global isr_stub_31

; IRQ stubs (vectors 32-47)
global irq_stub_0
global irq_stub_1
global irq_stub_2
global irq_stub_3
global irq_stub_4
global irq_stub_5
global irq_stub_6
global irq_stub_7
global irq_stub_8
global irq_stub_9
global irq_stub_10
global irq_stub_11
global irq_stub_12
global irq_stub_13
global irq_stub_14
global irq_stub_15

; Default stub for unused vectors
global isr_stub_default

; ===========================================================================
; Macro: Push all general purpose registers
; Must match interrupt_frame_t structure in idt.h
; ===========================================================================

%macro PUSH_ALL_REGS 0
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
%endmacro

; ===========================================================================
; Macro: Pop all general purpose registers
; ===========================================================================

%macro POP_ALL_REGS 0
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
%endmacro

; ===========================================================================
; Macro: ISR stub WITHOUT error code (CPU doesn't push one)
; We push a dummy error code (0) to keep stack frame consistent
; ===========================================================================

%macro ISR_NO_ERROR 1
isr_stub_%1:
    push qword 0            ; Dummy error code
    push qword %1           ; Vector number
    jmp isr_common_stub
%endmacro

; ===========================================================================
; Macro: ISR stub WITH error code (CPU pushes it automatically)
; ===========================================================================

%macro ISR_ERROR 1
isr_stub_%1:
    ; Error code already pushed by CPU
    push qword %1           ; Vector number
    jmp isr_common_stub
%endmacro

; ===========================================================================
; Macro: IRQ stub (hardware interrupts never have error codes)
; ===========================================================================

%macro IRQ_STUB 2
irq_stub_%1:
    push qword 0            ; Dummy error code
    push qword %2           ; Vector number (IRQ + 32)
    jmp isr_common_stub
%endmacro

; ===========================================================================
; Text Section
; ===========================================================================

FXSAVE_AREA equ 512

section .text

; ===========================================================================
; Common ISR stub
; Saves registers, calls C handler, restores registers
; ===========================================================================

isr_common_stub:
    ; At this point, stack has (from top):
    ; [RSP+0]  = vector number (pushed by our stub)
    ; [RSP+8]  = error code (pushed by CPU or dummy)
    ; [RSP+16] = RIP (pushed by CPU)
    ; [RSP+24] = CS (pushed by CPU)
    ; [RSP+32] = RFLAGS (pushed by CPU)
    ; [RSP+40] = RSP (pushed by CPU - always in 64-bit mode)
    ; [RSP+48] = SS (pushed by CPU - always in 64-bit mode)
    
    ; Save all general purpose registers
    PUSH_ALL_REGS
    
    ; At this point, stack frame is complete (interrupt_frame_t)
    ; In 64-bit mode, CPU always pushes SS:RSP even for same-privilege interrupts.
    ; Stack layout (176 bytes total):
    ;   - 15 GPRs: 120 bytes
    ;   - vector + error_code: 16 bytes  
    ;   - RIP + CS + RFLAGS + RSP + SS: 40 bytes
    ; This is 16-byte aligned, so no further alignment needed.
    
    ; Save the interrupted code's x87/SSE state. The kernel is compiled
    ; with SSE (GCC uses XMM registers for copies and zeroing), and so are
    ; the C handlers, so without this an interrupt corrupted whatever XMM
    ; values the interrupted code held. 512 bytes keeps RSP 16-byte
    ; aligned, as FXSAVE requires. AVX and wider state is not touched by
    ; the hypervisor (no -mavx), so FXSAVE covers everything it uses.
    sub rsp, FXSAVE_AREA
    fxsave64 [rsp]

    ; Pass pointer to interrupt frame as first argument (rdi)
    lea rdi, [rsp + FXSAVE_AREA]
    
    ; Call C handler
    ; void interrupt_handler(interrupt_frame_t *frame)
    ; Note: We don't need to save RSP because we don't modify it,
    ; and the C function follows AMD64 ABI (callee-saved registers preserved)
    call interrupt_handler

    fxrstor64 [rsp]
    add rsp, FXSAVE_AREA
    
    ; Restore all general purpose registers
    ; RSP is still pointing to our frame since we didn't modify it
    POP_ALL_REGS
    
    ; Remove vector number and error code from stack
    add rsp, 16
    
    ; Return from interrupt
    ; IRETQ pops: RIP, CS, RFLAGS, RSP, SS
    iretq

; ===========================================================================
; CPU Exception Stubs (Vectors 0-31)
; ===========================================================================

; Vector 0: Divide Error (#DE) - No error code
ISR_NO_ERROR 0

; Vector 1: Debug Exception (#DB) - No error code
ISR_NO_ERROR 1

; Vector 2: NMI Interrupt - No error code
ISR_NO_ERROR 2

; Vector 3: Breakpoint (#BP) - No error code
ISR_NO_ERROR 3

; Vector 4: Overflow (#OF) - No error code
ISR_NO_ERROR 4

; Vector 5: BOUND Range Exceeded (#BR) - No error code
ISR_NO_ERROR 5

; Vector 6: Invalid Opcode (#UD) - No error code
ISR_NO_ERROR 6

; Vector 7: Device Not Available (#NM) - No error code
ISR_NO_ERROR 7

; Vector 8: Double Fault (#DF) - Error code (always 0)
ISR_ERROR 8

; Vector 9: Coprocessor Segment Overrun - No error code (reserved/legacy)
ISR_NO_ERROR 9

; Vector 10: Invalid TSS (#TS) - Error code
ISR_ERROR 10

; Vector 11: Segment Not Present (#NP) - Error code
ISR_ERROR 11

; Vector 12: Stack-Segment Fault (#SS) - Error code
ISR_ERROR 12

; Vector 13: General Protection Fault (#GP) - Error code
ISR_ERROR 13

; Vector 14: Page Fault (#PF) - Error code
ISR_ERROR 14

; Vector 15: Reserved - No error code
ISR_NO_ERROR 15

; Vector 16: x87 FPU Error (#MF) - No error code
ISR_NO_ERROR 16

; Vector 17: Alignment Check (#AC) - Error code
ISR_ERROR 17

; Vector 18: Machine Check (#MC) - No error code
ISR_NO_ERROR 18

; Vector 19: SIMD Floating-Point (#XM/#XF) - No error code
ISR_NO_ERROR 19

; Vector 20: Virtualization Exception (#VE) - No error code
ISR_NO_ERROR 20

; Vector 21: Control Protection Exception (#CP) - Error code
ISR_ERROR 21

; Vectors 22-27: Reserved
ISR_NO_ERROR 22
ISR_NO_ERROR 23
ISR_NO_ERROR 24
ISR_NO_ERROR 25
ISR_NO_ERROR 26
ISR_NO_ERROR 27

; Vector 28: Hypervisor Injection Exception (#HV) - No error code
ISR_NO_ERROR 28

; Vector 29: VMM Communication Exception (#VC) - Error code
ISR_ERROR 29

; Vector 30: Security Exception (#SX) - Error code
ISR_ERROR 30

; Vector 31: Reserved
ISR_NO_ERROR 31

; ===========================================================================
; Hardware IRQ Stubs (Vectors 32-47)
; PIC remapped: IRQ 0-7 -> Vectors 32-39, IRQ 8-15 -> Vectors 40-47
; ===========================================================================

; IRQ 0: Programmable Interval Timer (Vector 32)
IRQ_STUB 0, 32

; IRQ 1: Keyboard (Vector 33)
IRQ_STUB 1, 33

; IRQ 2: Cascade (used internally by PICs, never raised) (Vector 34)
IRQ_STUB 2, 34

; IRQ 3: COM2 (Vector 35)
IRQ_STUB 3, 35

; IRQ 4: COM1 (Vector 36)
IRQ_STUB 4, 36

; IRQ 5: LPT2 (Vector 37)
IRQ_STUB 5, 37

; IRQ 6: Floppy Disk (Vector 38)
IRQ_STUB 6, 38

; IRQ 7: LPT1 / Spurious (Vector 39)
IRQ_STUB 7, 39

; IRQ 8: CMOS Real-Time Clock (Vector 40)
IRQ_STUB 8, 40

; IRQ 9: Free for peripherals (ACPI) (Vector 41)
IRQ_STUB 9, 41

; IRQ 10: Free for peripherals (Vector 42)
IRQ_STUB 10, 42

; IRQ 11: Free for peripherals (Vector 43)
IRQ_STUB 11, 43

; IRQ 12: PS/2 Mouse (Vector 44)
IRQ_STUB 12, 44

; IRQ 13: FPU / Coprocessor / Inter-processor (Vector 45)
IRQ_STUB 13, 45

; IRQ 14: Primary ATA Hard Disk (Vector 46)
IRQ_STUB 14, 46

; IRQ 15: Secondary ATA Hard Disk (Vector 47)
IRQ_STUB 15, 47

; ===========================================================================
; Default stub for unused/unknown interrupt vectors
; Used for vectors 48-255
; ===========================================================================

isr_stub_default:
    push qword 0            ; Dummy error code
    push qword 0xFF         ; Unknown vector marker
    jmp isr_common_stub

; ===========================================================================
; End of file
; ===========================================================================
