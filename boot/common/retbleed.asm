; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
;
; Return-speculation hygiene on VM exit: RSB fill and Retbleed untraining.
;
; qv_vmexit_return_hygiene is the first thing every VM-exit path runs, before
; any RET (svm_asm.asm right after VMLOAD; the HOST_RIP landings in
; vmx_guest_test.c). Interrupts are off on both. It preserves every general
; register and touches only RFLAGS, so the guest's registers are intact when
; the exit path goes on to save them.
;
; 1. RSB fill, every exit, every CPU. The guest may have left entries in
;    the return stack buffer that point at host code of its choosing.
;    Thirty-two CALLs whose return addresses are dropped replace them with
;    entries pointing at INT3s (Linux's FILL_RETURN_BUFFER on VM exit). It
;    also keeps the host's next returns from underflowing the RSB, which on
;    Intel parts without enhanced IBRS (Skylake) would predict them from
;    the branch target buffer before the C exit hook rewrites SPEC_CTRL.
;
; 2. Retbleed untraining (QV_RETBLEED=thunk builds), only where boot chose
;    it (qv_retbleed_untrain_on, set by mitigations_init: AMD family
;    0x15-0x17 and Hygon 0x18 without BTC_NO, as Linux's X86_BUG_RETBLEED).
;    The kernel's C code is built with -mfunction-return=thunk-extern, so
;    every C return is a JMP to __x86_return_thunk and all of them share its
;    one RET. Executed from qv_retbleed_untrain, the bytes F6 C3 CC decode as
;    TEST BL, 0xCC: decoding that instruction evicts any branch-target
;    prediction a guest attached to the thunk's RET (the RET byte is not an
;    instruction boundary then). LFENCE completes it, and the backwards JMP
;    then executes the RET architecturally, which leaves a correct
;    prediction of type "return" for it. INT3s stop straight-line
;    speculation. Same layout as Linux's retbleed_untrain_ret: the thunk's
;    RET starts a 64-byte line, the untraining entry is the byte before it.
;
; QV_RETBLEED=count (measurement only): the thunk counts the C returns in
; qv_return_count, so the benchmarks report returns per VM exit.

bits 64

extern qv_retbleed_untrain_on

section .text

global qv_vmexit_return_hygiene
qv_vmexit_return_hygiene:
    push rcx
    mov ecx, 16                 ; 16 x 2 CALLs = 32 RSB entries
.fill:
    call .one
    int3                        ; speculation trap for the dropped entry
.one:
    call .two
    int3
.two:
    dec ecx
    jnz .fill
    add rsp, 32 * 8             ; drop the 32 return addresses
    lfence                      ; no speculation past an unfinished fill
    pop rcx
%ifdef QV_RETBLEED_THUNK
    cmp byte [rel qv_retbleed_untrain_on], 0
    jne qv_retbleed_untrain     ; its RET (the thunk's) returns to our caller
%endif
    ret
    int3

; int qv_vmexit_hygiene_selftest(void): 0 when qv_vmexit_return_hygiene left
; every general register, RSP and the stack contents it was called with
; unchanged (the VM-exit paths rely on that: the guest's registers are live
; when they call it); 1 otherwise. Half the values are negative, so a
; clobbered upper half is caught too.
section .bss
selftest_rsp: resq 1
section .text
global qv_vmexit_hygiene_selftest
qv_vmexit_hygiene_selftest:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    push qword 0x2468ACE            ; a stack word that must survive
    mov [rel selftest_rsp], rsp
    mov rax, 1589641216
    mov rbx, -4215
    mov rcx, 1589641762
    mov rdx, -4453
    mov rsi, 1589642308
    mov rdi, -4691
    mov rbp, 1589642854
    mov r8, -4929
    mov r9, 1589643400
    mov r10, -5167
    mov r11, 1589643946
    mov r12, -5405
    mov r13, 1589644492
    mov r14, -5643
    mov r15, 1589645038
    call qv_vmexit_return_hygiene
    cmp rsp, [rel selftest_rsp]
    jne .fail
    cmp qword [rsp], 0x2468ACE
    jne .fail
    cmp rax, 1589641216
    jne .fail
    cmp rbx, -4215
    jne .fail
    cmp rcx, 1589641762
    jne .fail
    cmp rdx, -4453
    jne .fail
    cmp rsi, 1589642308
    jne .fail
    cmp rdi, -4691
    jne .fail
    cmp rbp, 1589642854
    jne .fail
    cmp r8, -4929
    jne .fail
    cmp r9, 1589643400
    jne .fail
    cmp r10, -5167
    jne .fail
    cmp r11, 1589643946
    jne .fail
    cmp r12, -5405
    jne .fail
    cmp r13, 1589644492
    jne .fail
    cmp r14, -5643
    jne .fail
    cmp r15, 1589645038
    jne .fail
    xor eax, eax
    jmp .done
.fail:
    mov rsp, [rel selftest_rsp]
    mov eax, 1
.done:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

%ifdef QV_RETBLEED_COUNT

section .bss
global qv_return_count
align 8
qv_return_count:
    resq 1

section .text
global __x86_return_thunk
__x86_return_thunk:
    inc qword [rel qv_return_count]   ; flags: C returns never carry them
    ret
    int3

%else

section .text.retbleed progbits alloc exec nowrite align=64

global qv_retbleed_untrain
global __x86_return_thunk

    times 63 db 0xcc

qv_retbleed_untrain:
    db 0xf6                     ; F6 C3 CC = TEST BL, 0xCC from here

__x86_return_thunk:
    ret                         ; C3: the shared RET of all C returns
    int3                        ; CC

    lfence
    jmp __x86_return_thunk      ; execute the RET (returns to our caller)
    int3

%endif
