; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
;
; Retbleed return thunk and untraining sequence (AMD Zen 1/2 "unret").
;
; With QV_RETBLEED=thunk the kernel's C code is built with
; -mfunction-return=thunk-extern: every RET becomes JMP __x86_return_thunk,
; so all returns share one RET instruction. The VM-exit paths (svm_asm.asm,
; vmx_guest_test.c) call qv_retbleed_untrain before the first RET after the
; guest ran. Executed from qv_retbleed_untrain, the bytes F6 C3 CC decode as
; TEST BL, 0xCC: decoding that instruction evicts any branch-target
; prediction a guest attached to the thunk's RET (the RET byte is not an
; instruction boundary then). LFENCE completes it, and the backwards JMP then
; executes the RET architecturally, which leaves a correct prediction of
; type "return" for it. INT3s stop straight-line speculation.
;
; Same layout as Linux's retbleed_untrain_ret: the thunk's RET starts a
; 64-byte line, and the untraining entry is the byte before it.
;
; In builds without QV_RETBLEED=thunk nothing references these symbols.
;
; QV_RETBLEED=count (measurement only): the same -mfunction-return build,
; but the thunk counts the returns in qv_return_count, so the benchmarks can
; report how many C returns each VM-exit path executes. No untraining.

bits 64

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
