; ===========================================================================
; QuantaVirt Hypervisor - AMD SVM Assembly Routines
; File: boot/common/svm_asm.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
;
; Low-level AMD SVM instructions and VMRUN wrapper.
; These routines handle the critical host/guest state transitions.
;
; Reference: AMD64 Architecture Programmer's Manual, Volume 2
;            Chapter 15: Secure Virtual Machine
;
; ===========================================================================

[BITS 64]
[DEFAULT REL]

; Returns go through the kernel's return thunk (boot/common/retbleed.asm),
; as the C code's do, so boot's SRSO safe-RET patch covers them too.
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

; ===========================================================================
; External References
; ===========================================================================

; We need access to the vCPU structure offsets
; svm_vcpu_t layout (from svm.h):
;   vmcb:       0x00  (pointer)
;   vmcb_pa:    0x08  (uint64_t)
;   rbx:        0x10
;   rcx:        0x18
;   rdx:        0x20
;   rsi:        0x28
;   rdi:        0x30
;   rbp:        0x38
;   r8:         0x40
;   r9:         0x48
;   r10:        0x50
;   r11:        0x58
;   r12:        0x60
;   r13:        0x68
;   r14:        0x70
;   r15:        0x78
;   xcr0:       0x80
;   host_cr3:   0x88
;   host_rsp:   0x90

%define VCPU_VMCB       0x00
%define VCPU_VMCB_PA    0x08
%define VCPU_RBX        0x10
%define VCPU_RCX        0x18
%define VCPU_RDX        0x20
%define VCPU_RSI        0x28
%define VCPU_RDI        0x30
%define VCPU_RBP        0x38
%define VCPU_R8         0x40
%define VCPU_R9         0x48
%define VCPU_R10        0x50
%define VCPU_R11        0x58
%define VCPU_R12        0x60
%define VCPU_R13        0x68
%define VCPU_R14        0x70
%define VCPU_R15        0x78
%define VCPU_XCR0       0x80
%define VCPU_HOST_CR3   0x88
%define VCPU_HOST_RSP   0x90

; VMCB offsets for RAX (in state save area)
; VMCB state save area starts at offset 0x400
; RAX is at offset 0x5F8 from VMCB start
%define VMCB_STATE_RAX  0x5F8

; ===========================================================================
; Global Symbols
; ===========================================================================

global svm_vmrun_asm
extern qv_vmexit_return_hygiene

; Physical address of the page VMSAVE stores the host's FS/GS/TR/LDTR,
; KernelGsBase, STAR/LSTAR/CSTAR/SFMASK and SYSENTER_* in (svm.c).
extern g_svm_host_vmsave_pa
extern guest_fpu_svm_enter
extern guest_fpu_svm_exit
global svm_vmsave
global svm_vmload
global svm_stgi
global svm_clgi
global svm_invlpga
global svm_vmrun_raw

section .text

; ===========================================================================
; svm_vmrun_asm - Execute VMRUN with full GPR save/restore
; ===========================================================================
;
; Prototype: uint64_t svm_vmrun_asm(svm_vcpu_t *vcpu)
;
; This is the main entry point for running a guest vCPU.
; It:
;   1. Saves host GPRs to stack
;   2. Saves host RSP to vcpu->host_rsp
;   3. Clears GIF (CLGI) to prevent interrupts during transition
;   4. Loads VMCB address into RAX
;   5. Loads guest GPRs from vcpu structure
;   6. Executes VMRUN (enters guest)
;   7. After VM exit: saves guest GPRs to vcpu structure  
;   8. Sets GIF (STGI) to allow interrupts
;   9. Restores host GPRs from stack
;  10. Returns exit code from VMCB
;
; Arguments:
;   RDI = pointer to svm_vcpu_t
;
; Returns:
;   RAX = exit code from VMCB
;
; ===========================================================================

svm_vmrun_asm:
    ; -----------------------------------------------------------------------
    ; Save host callee-saved registers (System V AMD64 ABI)
    ; Caller-saved: RAX, RCX, RDX, RSI, RDI, R8-R11
    ; Callee-saved: RBX, RBP, R12-R15
    ; -----------------------------------------------------------------------
    push rbp
    mov rbp, rsp
    
    push rbx
    push r12
    push r13
    push r14
    push r15
    
    ; Save RDI (vcpu pointer) - we'll need it after VMRUN
    push rdi
    
    ; -----------------------------------------------------------------------
    ; Save host RSP to vcpu->host_rsp (for emergency recovery)
    ; -----------------------------------------------------------------------
    mov [rdi + VCPU_HOST_RSP], rsp
    
    ; -----------------------------------------------------------------------
    ; Clear Global Interrupt Flag (CLGI)
    ; This prevents physical interrupts during guest entry/exit
    ; -----------------------------------------------------------------------
    clgi

    ; -----------------------------------------------------------------------
    ; Load the guest's x87/SSE/AVX state and XCR0 (boot/common/guest_fpu.c).
    ; Here, with GIF clear, so no interrupt handler runs host SSE code on
    ; the guest's registers before VMRUN. RSP is 16-byte aligned (return
    ; address + 7 pushes). The call clobbers caller-saved registers only;
    ; RDI (the vcpu) is reloaded from the stack.
    ; -----------------------------------------------------------------------
    call guest_fpu_svm_enter
    mov rdi, [rsp]

    ; -----------------------------------------------------------------------
    ; Swap the state VMRUN does not: FS, GS, TR, LDTR (hidden parts),
    ; KernelGsBase, STAR, LSTAR, CSTAR, SFMASK, SYSENTER_CS/ESP/EIP.
    ; Save the host's copy, then load the guest's from its VMCB. Without
    ; this the guest ran on the host's values and its WRMSRs to the
    ; pass-through MSRs (svm.c) would land in the host.
    ; Nothing between here and the host VMLOAD below may use FS or GS.
    ; -----------------------------------------------------------------------
    mov rax, [rel g_svm_host_vmsave_pa]
    vmsave
    mov rax, [rdi + VCPU_VMCB_PA]
    vmload

    ; -----------------------------------------------------------------------
    ; Load VMCB physical address into RAX for VMRUN
    ; -----------------------------------------------------------------------
    mov rax, [rdi + VCPU_VMCB_PA]
    
    ; -----------------------------------------------------------------------
    ; Save vcpu pointer in R15 (callee-saved, survives VMRUN)
    ; Actually, VMRUN clobbers all GPRs, so we need to use the stack
    ; -----------------------------------------------------------------------
    ; vcpu pointer is already saved on stack at [rsp]
    
    ; -----------------------------------------------------------------------
    ; Load guest GPRs from vcpu structure
    ; Note: RAX is loaded from VMCB by VMRUN automatically
    ; We load all other GPRs from the vcpu struct
    ; -----------------------------------------------------------------------
    ; Save VMCB PA temporarily
    push rax
    
    ; RDI still has vcpu pointer
    mov rbx, [rdi + VCPU_RBX]
    mov rcx, [rdi + VCPU_RCX]
    mov rdx, [rdi + VCPU_RDX]
    mov rsi, [rdi + VCPU_RSI]
    mov rbp, [rdi + VCPU_RBP]
    mov r8,  [rdi + VCPU_R8]
    mov r9,  [rdi + VCPU_R9]
    mov r10, [rdi + VCPU_R10]
    mov r11, [rdi + VCPU_R11]
    mov r12, [rdi + VCPU_R12]
    mov r13, [rdi + VCPU_R13]
    mov r14, [rdi + VCPU_R14]
    mov r15, [rdi + VCPU_R15]
    
    ; Load guest RDI last (we were using it for vcpu pointer)
    mov rdi, [rdi + VCPU_RDI]
    
    ; Restore VMCB PA into RAX
    pop rax
    
    ; -----------------------------------------------------------------------
    ; Execute VMRUN
    ; 
    ; VMRUN instruction:
    ;   - RAX contains physical address of VMCB
    ;   - Processor saves host state to host save area (VM_HSAVE_PA MSR)
    ;   - Processor loads guest state from VMCB
    ;   - Begins executing guest code
    ;   - On VM exit, guest state saved to VMCB, host state restored
    ;   - Execution continues at instruction after VMRUN
    ; -----------------------------------------------------------------------
    vmrun

    ; -----------------------------------------------------------------------
    ; RAX = VMCB PA here. Store the guest's FS/GS/TR/LDTR/KernelGsBase/
    ; syscall/SYSENTER state into its VMCB, then reload the host's. Only
    ; RAX is touched, so the guest GPRs are still live for the code below.
    ; -----------------------------------------------------------------------
    vmsave
    mov rax, [rel g_svm_host_vmsave_pa]
    vmload
    ; Before the first RET after the guest ran: fill the RSB and, where boot
    ; chose them, IBPB and untrain the return thunk (Retbleed or SRSO,
    ; boot/common/retbleed.asm). GIF is still 0, so no interrupt handler
    ; runs first. Touches only RFLAGS.
    call qv_vmexit_return_hygiene

    ; -----------------------------------------------------------------------
    ; VM Exit occurred - we're back in host context
    ; All GPRs now contain guest values (except RAX which has VMCB PA)
    ; 
    ; We need to:
    ;   1. Save guest GPRs to vcpu structure
    ;   2. Restore host GPRs
    ; -----------------------------------------------------------------------
    
    ; -----------------------------------------------------------------------
    ; Save guest GPRs
    ; Problem: We don't have vcpu pointer! It was in RDI which now has guest value.
    ; Solution: We saved it on the stack before loading guest regs.
    ;
    ; Current stack layout:
    ;   [rsp+0x00] = vcpu pointer (pushed before guest GPR load)  <- WRONG!
    ;   
    ; Actually, we popped it when loading VMCB PA. Let's fix this.
    ; We need to use a different approach: save vcpu pointer in a 
    ; callee-saved location that VMRUN doesn't touch.
    ;
    ; Actually, VMRUN *does* touch all GPRs - it loads guest GPRs from VMCB.
    ; The only things preserved are:
    ;   - Host save area (contains host state)
    ;   - Stack (pointed to by saved RSP)
    ;
    ; So our vcpu pointer on the stack is still valid!
    ; The stack pointer was saved in VMCB control area and restored on exit.
    ; -----------------------------------------------------------------------
    
    ; Save guest RAX first (it still has VMCB PA, we need guest RAX from VMCB)
    ; Actually, after VMRUN, RAX has whatever guest left in it
    ; No wait - checking AMD manual: "On #VMEXIT, RAX is loaded with the 
    ; physical address of the VMCB" - so RAX has VMCB PA, not guest RAX
    
    ; Save VMCB PA (in RAX)
    push rax
    
    ; Save guest RDI so we can use it
    push rdi
    
    ; Get vcpu pointer from stack (it's at [rsp + 0x18] now)
    ; Stack: [rsp+0x00]=rdi, [rsp+0x08]=rax(vmcb_pa), [rsp+0x10]=vcpu_ptr
    ; Wait, let me recalculate...
    ;
    ; Before vmrun we had:
    ;   push rdi (vcpu)        <- saved vcpu ptr
    ;   push rax (vmcb_pa)     <- then we popped this, so it's gone
    ;
    ; Actually, we did: push rdi, then push rax, load guest regs, pop rax, vmrun
    ; So after vmrun, stack has: [rsp] = original vcpu push
    ;
    ; After our pushes: [rsp+0x00]=rdi, [rsp+0x08]=rax, [rsp+0x10]=vcpu
    mov rdi, [rsp + 0x10]       ; RDI = vcpu pointer
    
    ; Now save all guest GPRs to vcpu structure
    mov [rdi + VCPU_RBX], rbx
    mov [rdi + VCPU_RCX], rcx
    mov [rdi + VCPU_RDX], rdx
    mov [rdi + VCPU_RSI], rsi
    mov [rdi + VCPU_RBP], rbp
    mov [rdi + VCPU_R8],  r8
    mov [rdi + VCPU_R9],  r9
    mov [rdi + VCPU_R10], r10
    mov [rdi + VCPU_R11], r11
    mov [rdi + VCPU_R12], r12
    mov [rdi + VCPU_R13], r13
    mov [rdi + VCPU_R14], r14
    mov [rdi + VCPU_R15], r15
    
    ; Save guest RDI (we pushed it)
    pop rax                     ; RAX = guest RDI value
    mov [rdi + VCPU_RDI], rax
    
    ; Guest RAX is in the VMCB state save area (hardware saves it there)
    ; We need to read it from VMCB
    mov rax, [rdi + VCPU_VMCB]  ; RAX = VMCB virtual address
    mov rax, [rax + VMCB_STATE_RAX]  ; RAX = guest RAX value
    ; Store to a temp location... actually vcpu doesn't have a rax field
    ; because guest RAX is in VMCB. So we don't need to save it separately.
    
    ; Pop the saved VMCB PA (we don't need it anymore)
    pop rax

    ; -----------------------------------------------------------------------
    ; Save the guest's x87/SSE/AVX state and reset the registers before
    ; STGI lets host interrupt handlers run. The guest GPRs are already
    ; stored; [rsp] is the vcpu pointer again, RSP 16-byte aligned.
    ; -----------------------------------------------------------------------
    call guest_fpu_svm_exit
    mov rdi, [rsp]

    ; -----------------------------------------------------------------------
    ; Set Global Interrupt Flag (STGI)
    ; Re-enable physical interrupt delivery
    ; -----------------------------------------------------------------------
    stgi
    
    ; -----------------------------------------------------------------------
    ; Get exit code from VMCB to return
    ; -----------------------------------------------------------------------
    mov rax, [rdi + VCPU_VMCB]      ; RAX = VMCB virtual address
    mov rax, [rax + 0x70]           ; RAX = exit_code (VMCB offset 0x70)
    
    ; -----------------------------------------------------------------------
    ; Restore vcpu pointer from stack and clean up
    ; -----------------------------------------------------------------------
    pop rdi                         ; Restore original vcpu push
    
    ; -----------------------------------------------------------------------
    ; Restore host callee-saved registers
    ; -----------------------------------------------------------------------
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    
    pop rbp
    QV_RET


; ===========================================================================
; svm_vmrun_raw - Simple VMRUN wrapper (no GPR save/restore)
; ===========================================================================
;
; Prototype: void svm_vmrun_raw(uint64_t vmcb_pa)
;
; Minimal wrapper - just executes VMRUN. Caller is responsible for
; all state save/restore. Used for testing.
;
; Arguments:
;   RDI = physical address of VMCB
;
; ===========================================================================

svm_vmrun_raw:
    push rbp
    mov rbp, rsp
    
    ; Load VMCB PA into RAX
    mov rax, rdi
    
    ; Execute VMRUN
    vmrun
    
    pop rbp
    QV_RET


; ===========================================================================
; svm_vmsave - Execute VMSAVE instruction
; ===========================================================================
;
; Prototype: void svm_vmsave(uint64_t pa)
;
; VMSAVE saves additional host state (FS, GS, TR, LDTR, KernelGSBase,
; STAR, LSTAR, CSTAR, SFMASK, SYSENTER_*) to the specified area.
;
; Arguments:
;   RDI = physical address of save area (page-aligned)
;
; ===========================================================================

svm_vmsave:
    mov rax, rdi
    vmsave
    QV_RET


; ===========================================================================
; svm_vmload - Execute VMLOAD instruction  
; ===========================================================================
;
; Prototype: void svm_vmload(uint64_t vmcb_pa)
;
; VMLOAD loads additional state (FS, GS, TR, LDTR, KernelGSBase,
; STAR, LSTAR, CSTAR, SFMASK, SYSENTER_*) from VMCB.
;
; Arguments:
;   RDI = physical address of VMCB
;
; ===========================================================================

svm_vmload:
    mov rax, rdi
    vmload
    QV_RET


; ===========================================================================
; svm_stgi - Set Global Interrupt Flag
; ===========================================================================
;
; Prototype: void svm_stgi(void)
;
; STGI sets GIF=1, enabling physical interrupts in host.
; Must be executed after VM exit handling is complete.
;
; ===========================================================================

svm_stgi:
    stgi
    QV_RET


; ===========================================================================
; svm_clgi - Clear Global Interrupt Flag
; ===========================================================================
;
; Prototype: void svm_clgi(void)
;
; CLGI sets GIF=0, blocking physical interrupts.
; Used during sensitive host operations.
;
; ===========================================================================

svm_clgi:
    clgi
    QV_RET


; ===========================================================================
; svm_invlpga - Invalidate TLB Entry
; ===========================================================================
;
; Prototype: void svm_invlpga(uint64_t addr, uint32_t asid)
;
; INVLPGA invalidates TLB entries matching the virtual address and ASID.
; If ASID=0, invalidates entries in all ASIDs.
;
; Arguments:
;   RDI = virtual address
;   ESI = ASID (32-bit)
;
; ===========================================================================

svm_invlpga:
    mov rax, rdi        ; RAX = virtual address
    mov ecx, esi        ; ECX = ASID
    invlpga
    QV_RET


; ===========================================================================
; svm_skinit - Execute SKINIT instruction
; ===========================================================================
;
; Prototype: void svm_skinit(uint64_t slb_pa)
;
; SKINIT performs secure initialization (AMD Secure Loader).
; This is used for AMD TXT-like secure launch.
;
; Arguments:
;   RDI = physical address of Secure Loader Block (SLB)
;
; ===========================================================================

global svm_skinit
svm_skinit:
    mov eax, edi        ; EAX = SLB physical address (32-bit)
    skinit
    QV_RET


section .note.GNU-stack noalloc noexec nowrite progbits
