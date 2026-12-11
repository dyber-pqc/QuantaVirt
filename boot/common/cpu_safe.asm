; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
;
; MSR accesses that may fault, and the one write to kernel code.
;
; qv_rdmsr_safe / qv_wrmsr_safe: for MSRs a CPU may not have (the SRSO
; probes in security/side_channel/mitigations_init.c: PRED_CMD.SBPB, as
; Linux's wrmsrq_safe in amd.c, and BP_CFG). A #GP on the RDMSR or WRMSR
; below is caught by gpf_handler (boot/common/kernel_main.c), which resumes
; at qv_msr_safe_fault: the call returns -1 instead of halting. 0 on success.
;
; qv_text_write8: one aligned 8-byte store into kernel code, which
; hv_harden_memory has made read-only: with interrupts off and CR0.WP
; cleared for that store only. Used once at boot, before the APs start, to
; point __x86_return_thunk at the SRSO safe-RET thunk. Writing CR0 again
; serializes, so the new code is what runs next.

bits 64

%ifdef QV_RETBLEED_THUNK
%define QV_RET_THUNK
%elifdef QV_RETBLEED_COUNT
%define QV_RET_THUNK
%endif

%macro QV_RET 0
%ifdef QV_RET_THUNK
    jmp __x86_return_thunk
%else
    ret
%endif
    int3
%endmacro

%ifdef QV_RET_THUNK
extern __x86_return_thunk
%endif

section .text

global qv_rdmsr_safe
global qv_wrmsr_safe
global qv_msr_safe_rd_insn
global qv_msr_safe_wr_insn
global qv_msr_safe_fault
global qv_text_write8

; int qv_rdmsr_safe(uint32_t msr, uint64_t *value)
qv_rdmsr_safe:
    mov ecx, edi
qv_msr_safe_rd_insn:
    rdmsr
    shl rdx, 32
    or rax, rdx
    mov [rsi], rax
    xor eax, eax
    QV_RET

; int qv_wrmsr_safe(uint32_t msr, uint64_t value)
qv_wrmsr_safe:
    mov ecx, edi
    mov eax, esi
    mov rdx, rsi
    shr rdx, 32
qv_msr_safe_wr_insn:
    wrmsr
    xor eax, eax
    QV_RET

; Resumed here by gpf_handler when either instruction above faults. The
; stack is as it was at the faulting instruction (neither pushes).
qv_msr_safe_fault:
    mov eax, -1
    QV_RET

; void qv_text_write8(uint64_t *dst, uint64_t value); dst 8-byte aligned.
qv_text_write8:
    pushfq
    cli
    mov rax, cr0
    mov rcx, rax
    btr rax, 16                 ; CR0.WP off: supervisor writes ignore R/O
    mov cr0, rax
    mov [rdi], rsi              ; one aligned store: atomic for any reader
    mov cr0, rcx                ; WP back on; serializing
    popfq
    QV_RET

section .note.GNU-stack noalloc noexec nowrite progbits
