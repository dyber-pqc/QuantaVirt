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
; 2. IBPB (QV_RETBLEED=thunk builds), where boot chose it
;    (qv_ibpb_on_vmexit: SRSO on CPUs that are only affected guest -> host
;    and have the microcode that makes IBPB flush return predictions; see
;    security/side_channel/srso_select.h).
;
; 3. Untraining (QV_RETBLEED=thunk builds), the kind boot chose
;    (qv_ret_untrain, set by mitigations_init; values QV_UNTRAIN_* in
;    srso_select.h). The kernel's C code is built with
;    -mfunction-return=thunk-extern, so every C return is a JMP to
;    __x86_return_thunk and all of them share its one RET.
;    - Retbleed (AMD family 0x15-0x17, Hygon 0x18 without BTC_NO, as
;      Linux's X86_BUG_RETBLEED): executed from qv_retbleed_untrain, the
;      bytes F6 C3 CC decode as TEST BL, 0xCC: decoding that instruction
;      evicts any branch-target prediction a guest attached to the thunk's
;      RET (the RET byte is not an instruction boundary then). LFENCE
;      completes it, and the backwards JMP then executes the RET
;      architecturally, which leaves a correct prediction of type "return"
;      for it. INT3s stop straight-line speculation. Same layout as Linux's
;      retbleed_untrain_ret: the thunk's RET starts a 64-byte line, the
;      untraining entry is the byte before it.
;    - SRSO, "Inception" (AMD Zen 1/2 with SMT, Hygon 0x18, family 0x1a):
;      boot patches __x86_return_thunk into a JMP to qv_srso_return_thunk,
;      which CALLs qv_srso_safe_ret: that CALL pushes a return-stack entry
;      pointing at a UD2, the LEA drops its return address and the RET
;      returns to the real caller. Whatever a guest made the return stack
;      predict, this RET's prediction is the CALL's own (harmless) one.
;      qv_srso_untrain is a MOVABS whose 8-byte immediate is the safe RET's
;      code (Linux's srso_untrain_ret), the Retbleed trick for that RET.
;    - SRSO, aliased (AMD family 0x19, Zen 3/4): the untraining entry must
;      alias the safe RET in the branch predictor, so it is 2 MiB aligned
;      and the safe RET sits at the same address with bits 2, 8, 14 and 20
;      set (Linux's srso_alias_*; placed by boot/multiboot/linker.ld, which
;      asserts both).
;    Each untraining routine returns to our caller itself, through a RET
;    it has just made safe.
;
; Hand-written returns in the VM-exit path (here, svm_asm.asm, cpu_safe.asm)
; also go through __x86_return_thunk, in builds where it exists.
;
; QV_RETBLEED=count (measurement only): the thunk counts the C returns in
; qv_return_count, so the benchmarks report returns per VM exit.

bits 64

; Values of qv_ret_untrain (security/side_channel/srso_select.h).
%define QV_UNTRAIN_NONE         0
%define QV_UNTRAIN_RETBLEED     1
%define QV_UNTRAIN_SRSO         2
%define QV_UNTRAIN_SRSO_ALIAS   3

%ifdef QV_RETBLEED_THUNK
extern qv_ret_untrain
extern qv_ibpb_on_vmexit
%endif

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
    cmp byte [rel qv_ibpb_on_vmexit], 0
    jne .ibpb
.untrain:
    cmp byte [rel qv_ret_untrain], QV_UNTRAIN_RETBLEED
    je qv_retbleed_untrain      ; its RET (the thunk's) returns to our caller
    cmp byte [rel qv_ret_untrain], QV_UNTRAIN_SRSO
    je .srso
    cmp byte [rel qv_ret_untrain], QV_UNTRAIN_SRSO_ALIAS
    je qv_srso_alias_untrain    ; its safe RET returns to our caller
    jmp __x86_return_thunk
    int3
.srso:
    push rax                    ; the untraining MOVABS writes RAX
    call qv_srso_untrain
    pop rax
    jmp __x86_return_thunk      ; patched to the safe-RET thunk by boot
    int3
.ibpb:
    push rax
    push rcx
    push rdx
    mov ecx, 0x49               ; IA32_PRED_CMD
    mov eax, 1                  ; IBPB
    xor edx, edx
    wrmsr
    pop rdx
    pop rcx
    pop rax
    jmp .untrain
%else
    ret
%endif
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
%ifdef QV_RETBLEED_THUNK
    jmp __x86_return_thunk
%else
    ret
%endif
    int3

; ---------------------------------------------------------------------------
; SRSO safe RET (Linux's srso_untrain_ret / srso_safe_ret /
; srso_return_thunk), in every build, so the boot self-test and the
; microbenchmark run it on any CPU. qv_srso_safe_ret starts a 64-byte line
; (the linker script asserts it); qv_srso_untrain is the 2 bytes before it.
; ---------------------------------------------------------------------------
section .text.srso progbits alloc exec nowrite align=64

global qv_srso_untrain
global qv_srso_safe_ret
global qv_srso_return_thunk

    times 62 db 0xcc

qv_srso_untrain:
    db 0x48, 0xb8               ; MOVABS RAX, imm64: the next 8 bytes are its immediate

qv_srso_safe_ret:
    lea rsp, [rsp + 8]          ; 48 8D 64 24 08: drop the CALL's return address
    ret                         ; C3: returns to the caller of the thunk
    int3                        ; CC
    int3                        ; CC (end of the MOVABS immediate)
    lfence
    call qv_srso_safe_ret       ; untraining: execute the safe RET, return to our caller
    ud2

qv_srso_return_thunk:
    call qv_srso_safe_ret       ; the return-stack prediction is the UD2 below
    ud2

; ---------------------------------------------------------------------------
; SRSO safe RET, aliased pair for AMD family 0x19 (Linux's srso_alias_*).
; Two sections that boot/multiboot/linker.ld places: the untraining entry
; on a 2 MiB boundary, the safe RET at that address | 0x104104. The names
; do not start with ".text." so the kernel's *(.text.*) does not take them.
; ---------------------------------------------------------------------------
section .srso_alias_untrain progbits alloc exec nowrite align=64

global qv_srso_alias_untrain

qv_srso_alias_untrain:
    db 0x66, 0x90               ; two-byte NOP (ASM_NOP2)
    lfence
    jmp qv_srso_alias_return_thunk
    int3

section .srso_alias_safe progbits alloc exec nowrite align=1

global qv_srso_alias_safe_ret
global qv_srso_alias_return_thunk

qv_srso_alias_safe_ret:
    lea rsp, [rsp + 8]
    ret
    int3

qv_srso_alias_return_thunk:
    call qv_srso_alias_safe_ret
    ud2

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
%ifdef QV_BENCH_SRSO_THUNK          ; microbenchmark only: as boot patches it
    jmp near qv_srso_return_thunk
%elifdef QV_BENCH_SRSO_ALIAS_THUNK
    jmp near qv_srso_alias_return_thunk
%else
    ret                         ; C3: the shared RET of all C returns
    int3                        ; CC
%endif

    lfence
    jmp __x86_return_thunk      ; execute the RET (returns to our caller)
    int3

%endif
