; ===========================================================================
; QuantaVirt Hypervisor - Nested SVM self-test: the L1 guest hypervisor
; File: boot/common/svm_nested_guest.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
; A tiny guest hypervisor that SVM Test 15 (boot/common/guest_test.c)
; copies to 0x20000 and runs as L1: 64-bit, paging on (identity map of the
; first 16 MiB, RAM below 8 MiB), CPL 0, on the nested SVM of
; boot/common/svm_nested.c. L0 copies the L2 code to L1 0x51000.
;
; Phase 1, L1 alone:
;   CPUID: SVM in 8000_0001h, NP, decode assists, vGIF, virtual VMLOAD/
;   VMSAVE and vNMI and no AVIC/LBRV/pause filter in 8000_000Ah; VMRUN
;   and STGI #UD before EFER.SVME;
;   VM_CR (SVMDIS clear); EFER.SVME on; VM_HSAVE_PA (a misaligned value
;   is #GP); VMRUN of a misaligned rAX is #GP; four illegal VMCB12s
;   (EFER.SVME clear, ASID 0, EVENTINJ "exception" vector 2, no VMRUN
;   intercept) each end in VMEXIT_INVALID; VMSAVE/VMLOAD of KernelGsBase;
;   INVLPGA.
; Phase 2, L2 (32-bit protected mode on NPT12, paging on: one 4 MiB
; identity page, directory at L2 0x2000; QEMU's TCG skips the nested
; translation for a guest with paging off. L2 0-0x7FFF is L1
; 0x50000-0x57FFF, pages 5 and 6 at first unmapped, page 8 is L0's MMIO
; test device at L1 0xA00000). Exits L1 expects, in order:
;   CPUID (intercepted)            L1 emulates EAX
;   OUT 0x1234 (IOPM bit set)      port, size, direction, EXITINFO2
;   (OUT 0x80: IOPM bit clear, L0's)
;   RDMSR 0x10 (MSRPM bit set)     L1 emulates EAX; RCX is L2's
;   (KernelGsBase WRMSR/RDMSR: passed through; APIC_BASE: L0's)
;   #GP (RDMSR 0x1D9: L0 refuses it, L1 intercepts #GP); L1 sees L2's
;       KernelGsBase
;   #NPF at 0x5000 (not in NPT12): L1 maps it; the instruction bytes
;   VMMCALL: L1 remaps 0x3000 with TLB_CONTROL 1
;   VMMCALL: L1 injects INTR 0x30 with ESP 0x7000 (page 6 unmapped)
;   #NPF during delivery, EXITINTINFO = the INTR: L1 maps page 6 and
;       injects it again; L2's handler runs
;   VMMCALL: L1 sets V_IRQ 0x31 priority 2, V_TPR 8 (masked)
;   VMMCALL: still pending; L1 sets V_TPR 0, L2 takes it
;   VMMCALL: V_IRQ clear
;   #UD (UD2, intercepted); INT3 is L2's own (not intercepted)
;   VMLOAD, VMRUN in L2 (intercepted)
;   HLT, after L2 read 0xCAFEBABE from and stored 0x12345678 to L0's
;       MMIO device through NPT12
; Decode assists (L1 intercepts CR3 writes, CR0 reads, DR7 writes, INTn,
; INVLPG and #PF for these):
;   MOV CR3, EBP; MOV EDI, CR0; SMSW; MOV DR7, EDX   EXITINFO1 bit 63 and
;       the GPR (0 for SMSW)
;   INT 0x42                       EXITINFO1 0x42
;   INVLPG [EBX + ESI*4 + 0x10]    EXITINFO1 the linear address
;   #PF at 0x400000 (no PDE)       the instruction bytes
; Virtual GIF (V_GIF_ENABLE in VMCB12, STGI/CLGI not intercepted):
;   CLGI, VMMCALL                  V_GIF clear; L1 sets V_IRQ 0x32
;   STI, VMMCALL                   still pending: V_GIF holds it
;   STGI, STI, VMMCALL             taken, V_GIF set
; Virtual VMLOAD/VMSAVE (enable bit in VMCB12, VMLOAD not intercepted):
;   VMSAVE/VMLOAD at L2 0x7000     KernelGsBase through L2's save area
;   VMSAVE at L2 0x9000            #NPF to L1 (not in NPT12); L1 maps it
;   VMMCALL                        the save area at L1 0x58000; L1 sets
;                                  V_NMI_ENABLE and V_NMI
; vNMI: L2's NMI handler runs and does VMMCALL: V_NMI_MASK set; L1 sets
;   V_NMI again, which waits for the handler's IRET (no nested NMI), then
;   runs the handler a second time; VMMCALL: both clear
;   HLT
; Every VMRUN is between CLGI and STGI. Instruction intercepts check
; NRIP when CPUID offers NRIP save. Then RESULT gets the magic and L1
; ends with VMMCALL 1. Any failure stores its step number and executes
; HLT (Test 15 reports the step and the exit code L1 saw).
;
; The code is data to the hypervisor (.rodata): it runs only inside L1/L2.
; ===========================================================================

bits 64
default rel

; L1 physical (= linear) layout
L1_STACK        equ 0x2D000
L1_GDT          equ 0x2D000
L1_IDT          equ 0x2D100
DESC            equ 0x2D400         ; LGDT/LIDT operand
RESULT          equ 0x2E000
HSAVE           equ 0x2F000
VMCB12          equ 0x40000
SAVEAREA        equ 0x42000
IOPM12          equ 0x44000         ; 3 pages
MSRPM12         equ 0x48000         ; 2 pages
NPT12_PML4      equ 0x4A000
NPT12_PDPT      equ 0x4B000
NPT12_PD        equ 0x4C000
NPT12_PT        equ 0x4D000
L2_RAM          equ 0x50000         ; L2 GPA 0 (pages 0-7)
L2_PAGE3_NEW    equ 0x5E000         ; L2 0x3000 after the remap
VVM_PAGE        equ 0x58000         ; L2 0x9000 after the #NPF
MMIO_TEST       equ 0xA00000        ; L0's MMIO test device

; RESULT block (read by Test 15)
R_MAGIC         equ RESULT + 0
R_STEP          equ RESULT + 4
R_FEAT          equ RESULT + 8      ; CPUID 8000_000Ah EDX
R_NRIPS         equ RESULT + 12
R_FAULT         equ RESULT + 16     ; vector of the last L1 exception
R_RESUME        equ RESULT + 24     ; where the L1 #UD/#GP handlers return
R_EXITS         equ RESULT + 32     ; VMRUNs
R_LASTEXIT      equ RESULT + 40     ; exit code L1 saw last (qword)
R_EXPECT        equ RESULT + 48     ; exit code L1 expected
R_REV           equ RESULT + 52     ; CPUID 8000_000Ah EAX
R_NASID         equ RESULT + 56     ; CPUID 8000_000Ah EBX
RESULT_MAGIC    equ 0x4D56534E      ; "NSVM"

; VMCB offsets
C_ICPT_CR       equ 0x000
C_ICPT_DR       equ 0x004
C_ICPT_EXC      equ 0x008
C_ICPT_MISC1    equ 0x00C
C_ICPT_MISC2    equ 0x010
C_IOPM          equ 0x040
C_MSRPM         equ 0x048
C_ASID          equ 0x058
C_TLB_CTL       equ 0x05C
C_V_TPR         equ 0x060
C_V_IRQ         equ 0x061
C_V_PRIO        equ 0x062
C_V_MASKING     equ 0x063
C_V_VECTOR      equ 0x064
C_EXITCODE      equ 0x070
C_EXITINFO1     equ 0x078
C_EXITINFO2     equ 0x080
C_EXITINTINFO   equ 0x088
C_NP            equ 0x090
C_EVENTINJ      equ 0x0A8
C_NCR3          equ 0x0B0
C_VIRT_VMLOAD   equ 0x0B8
C_NRIP          equ 0x0C8
C_INSN_LEN      equ 0x0D0
C_INSN          equ 0x0D1
S_ES            equ 0x400
S_CS            equ 0x410
S_SS            equ 0x420
S_DS            equ 0x430
S_GDTR          equ 0x460
S_IDTR          equ 0x480
S_CPL           equ 0x4CB
S_EFER          equ 0x4D0
S_CR4           equ 0x548
S_CR3           equ 0x550
S_CR0           equ 0x558
S_DR7           equ 0x560
S_DR6           equ 0x568
S_RFLAGS        equ 0x570
S_RIP           equ 0x578
S_RSP           equ 0x5D8
S_RAX           equ 0x5F8
S_KGS           equ 0x620
S_GPAT          equ 0x668

EXIT_READ_CR0   equ 0x00
EXIT_WRITE_CR3  equ 0x13
EXIT_WRITE_DR7  equ 0x37
EXIT_EXCP_UD    equ 0x46
EXIT_EXCP_PF    equ 0x4E
EXIT_SWINT      equ 0x75
EXIT_INVLPG     equ 0x79
EXIT_EXCP_GP    equ 0x4D
EXIT_CPUID      equ 0x72
EXIT_HLT        equ 0x78
EXIT_IOIO       equ 0x7B
EXIT_MSR        equ 0x7C
EXIT_VMRUN      equ 0x80
EXIT_VMMCALL    equ 0x81
EXIT_VMLOAD     equ 0x82
EXIT_NPF        equ 0x400

NPT_RWU         equ 7               ; P | RW | US

; L2 address of an L2 label (L2 code runs at L2 0x1000)
%define L2A(x)  (0x1000 + ((x) - nsvm_test_l2_start))

; ---------------------------------------------------------------------------
; Helpers (macros: no CALL/RET)
; ---------------------------------------------------------------------------

%macro STEP 1
    mov     dword [abs R_STEP], %1
%endmacro

; Run the instruction(s) after the vector, which must raise that exception
; in L1. Clobbers R11.
%macro EXPECT_FAULT 2
    mov     dword [abs R_FAULT], 0xFF
    lea     r11, [rel %%resume]
    mov     [abs R_RESUME], r11
    %2
    jmp     fail
%%resume:
    cmp     dword [abs R_FAULT], %1
    jne     fail
%endmacro

; VMRUN of VMCB12, between CLGI and STGI
%macro RUN 0
    mov     qword [abs VMCB12 + C_EXITCODE], 0x5A5A
    clgi
    mov     eax, VMCB12
    vmrun
    stgi
    inc     dword [abs R_EXITS]
%endmacro

; The last #VMEXIT (or VMRUN failure) had exit code %1
%macro EXPECT_EXIT 1
    mov     rax, [abs VMCB12 + C_EXITCODE]
    mov     [abs R_LASTEXIT], rax
    mov     dword [abs R_EXPECT], %1
    cmp     rax, %1
    jne     fail
%endmacro

; L2 RIP past an intercepted instruction of %1 bytes; NRIP must be the
; same when NRIP save is offered
%macro L2_SKIP 1
    mov     rax, [abs VMCB12 + S_RIP]
    add     rax, %1
    cmp     dword [abs R_NRIPS], 0
    je      %%set
    cmp     rax, [abs VMCB12 + C_NRIP]
    jne     fail
%%set:
    mov     [abs VMCB12 + S_RIP], rax
%endmacro

; L2 RIP must be at L2 label %1
%macro L2_AT 1
    cmp     qword [abs VMCB12 + S_RIP], L2A(%1)
    jne     fail
%endmacro

; 64-bit interrupt gate %1 -> label %2 in the L1 IDT
%macro IDT_GATE 2
    lea     rax, [rel %2]
    mov     word [abs L1_IDT + %1 * 16], ax
    mov     word [abs L1_IDT + %1 * 16 + 2], 0x08
    mov     word [abs L1_IDT + %1 * 16 + 4], 0x8E00
    shr     rax, 16
    mov     word [abs L1_IDT + %1 * 16 + 6], ax
    shr     rax, 16
    mov     dword [abs L1_IDT + %1 * 16 + 8], eax
    mov     dword [abs L1_IDT + %1 * 16 + 12], 0
%endmacro

; 32-bit interrupt gate %1 -> L2 label %2 in the L2 IDT (L2 0x0)
%macro L2_GATE 2
    mov     dword [abs L2_RAM + %1 * 8], (0x08 << 16) | L2A(%2)
    mov     dword [abs L2_RAM + %1 * 8 + 4], 0x8E00
%endmacro

section .rodata
align 16

global nsvm_test_l1_start
global nsvm_test_l1_end
global nsvm_test_l2_start
global nsvm_test_l2_end

nsvm_test_l1_start:
    mov     rsp, L1_STACK
    lea     r11, [rel fail]
    mov     [abs R_RESUME], r11

    ; ---- L1's own GDT and IDT (#UD, #GP) ---------------------------------
    STEP    1
    mov     qword [abs L1_GDT], 0
    mov     rax, 0x00AF9A000000FFFF         ; 0x08: 64-bit code
    mov     [abs L1_GDT + 8], rax
    mov     rax, 0x00CF92000000FFFF         ; 0x10: data
    mov     [abs L1_GDT + 16], rax
    mov     word [abs DESC], 23
    mov     qword [abs DESC + 2], L1_GDT
    lgdt    [abs DESC]
    IDT_GATE 6, l1_isr_ud
    IDT_GATE 13, l1_isr_gp
    mov     word [abs DESC], 32 * 16 - 1
    mov     qword [abs DESC + 2], L1_IDT
    lidt    [abs DESC]

    ; ---- CPUID -----------------------------------------------------------
    STEP    2
    mov     eax, 0x80000001
    xor     ecx, ecx
    cpuid
    bt      ecx, 2                          ; SVM
    jnc     fail
    bt      ecx, 12                         ; SKINIT: not offered
    jc      fail
    mov     eax, 0x8000000A
    xor     ecx, ecx
    cpuid
    mov     [abs R_FEAT], edx
    mov     [abs R_REV], eax
    mov     [abs R_NASID], ebx
    test    eax, 0xFF                       ; revision
    jz      fail
    test    ebx, ebx                        ; ASIDs
    jz      fail
    bt      edx, 0                          ; nested paging
    jnc     fail
    bt      edx, 7                          ; decode assists
    jnc     fail
    bt      edx, 16                         ; vGIF
    jnc     fail
    bt      edx, 15                         ; virtual VMLOAD/VMSAVE
    jnc     fail
    bt      edx, 25                         ; vNMI
    jnc     fail
    ; LBRV, pause filter, AVIC: not offered
    test    edx, (1 << 1) | (1 << 10) | (1 << 13)
    jnz     fail
    xor     eax, eax
    bt      edx, 3                          ; NRIP save
    setc    al
    mov     [abs R_NRIPS], eax

    ; ---- SVM instructions before EFER.SVME: #UD --------------------------
    STEP    3
    mov     eax, VMCB12
    EXPECT_FAULT 6, vmrun
    EXPECT_FAULT 6, stgi

    ; ---- VM_CR, EFER.SVME, VM_HSAVE_PA -----------------------------------
    STEP    4
    mov     ecx, 0xC0010114
    rdmsr
    test    eax, 1 << 4                     ; SVMDIS
    jnz     fail
    STEP    5
    mov     ecx, 0xC0000080
    rdmsr
    bt      eax, 12
    jc      fail
    bts     eax, 12
    wrmsr
    rdmsr
    bt      eax, 12
    jnc     fail
    STEP    6
    mov     ecx, 0xC0010117
    mov     eax, HSAVE
    xor     edx, edx
    wrmsr
    xor     eax, eax
    rdmsr
    cmp     eax, HSAVE
    jne     fail
    mov     ecx, 0xC0010117
    mov     eax, HSAVE + 8
    xor     edx, edx
    EXPECT_FAULT 13, wrmsr
    STEP    7
    mov     eax, VMCB12 + 8                 ; misaligned VMCB
    EXPECT_FAULT 13, vmrun

    ; ---- Memory ------------------------------------------------------------
    STEP    8
    cld
    xor     eax, eax
    mov     edi, VMCB12                     ; VMCB12 .. NPT12 PT
    mov     ecx, (NPT12_PT + 0x1000 - VMCB12) / 8
    rep stosq
    mov     edi, L2_RAM                     ; L2 page 0 (IDT, GDT)
    mov     ecx, 0x1000 / 8
    rep stosq
    mov     edi, L2_RAM + 0x2000            ; L2 pages 2-7 (code: 1)
    mov     ecx, 0x6000 / 8
    rep stosq
    mov     edi, L2_PAGE3_NEW
    mov     ecx, 0x1000 / 8
    rep stosq
    mov     dword [abs L2_RAM + 0x3000], 0x11111111
    mov     dword [abs L2_PAGE3_NEW], 0x22222222
    mov     dword [abs L2_RAM + 0x5000], 0xC0FFEE05
    mov     dword [abs L2_RAM + 0x2000], 0x83       ; L2 PDE 0: 4 MiB, P, RW

    ; NPT12: L2 0-0x4FFF, 0x7000 -> L1 0x50000+; 0x8000 -> MMIO 0xA00000
    mov     qword [abs NPT12_PML4], NPT12_PDPT | NPT_RWU
    mov     qword [abs NPT12_PDPT], NPT12_PD | NPT_RWU
    mov     qword [abs NPT12_PD], NPT12_PT | NPT_RWU
    mov     qword [abs NPT12_PT + 0 * 8], (L2_RAM + 0x0000) | NPT_RWU
    mov     qword [abs NPT12_PT + 1 * 8], (L2_RAM + 0x1000) | NPT_RWU
    mov     qword [abs NPT12_PT + 2 * 8], (L2_RAM + 0x2000) | NPT_RWU
    mov     qword [abs NPT12_PT + 3 * 8], (L2_RAM + 0x3000) | NPT_RWU
    mov     qword [abs NPT12_PT + 4 * 8], (L2_RAM + 0x4000) | NPT_RWU
    mov     qword [abs NPT12_PT + 7 * 8], (L2_RAM + 0x7000) | NPT_RWU
    mov     qword [abs NPT12_PT + 8 * 8], MMIO_TEST | NPT_RWU

    ; L2 GDT (L2 0x800): null, 0x08 code32, 0x10 data32; IDT (L2 0x0)
    mov     rax, 0x00CF9A000000FFFF
    mov     [abs L2_RAM + 0x808], rax
    mov     rax, 0x00CF92000000FFFF
    mov     [abs L2_RAM + 0x810], rax
    L2_GATE 3, l2_isr3
    L2_GATE 0x30, l2_isr30
    L2_GATE 0x31, l2_isr31
    L2_GATE 0x32, l2_isr32
    L2_GATE 2, l2_nmi

    ; IOPM12: port 0x1234; MSRPM12: RDMSR 0x10
    or      byte [abs IOPM12 + 0x1234 / 8], 1 << (0x1234 % 8)
    or      byte [abs MSRPM12 + (0x10 * 2) / 8], 1 << ((0x10 * 2) % 8)

    ; ---- VMCB12 ------------------------------------------------------------
    STEP    9
    ; CPUID, HLT, IOIO, MSR, SHUTDOWN; VMRUN, VMMCALL, VMLOAD; #UD, #GP
    mov     dword [abs VMCB12 + C_ICPT_MISC1], (1 << 18) | (1 << 24) | (1 << 27) | (1 << 28) | (1 << 31)
    mov     dword [abs VMCB12 + C_ICPT_MISC2], 7
    mov     dword [abs VMCB12 + C_ICPT_EXC], (1 << 6) | (1 << 13)
    mov     qword [abs VMCB12 + C_IOPM], IOPM12
    mov     qword [abs VMCB12 + C_MSRPM], MSRPM12
    mov     dword [abs VMCB12 + C_ASID], 1
    mov     byte [abs VMCB12 + C_V_MASKING], 1
    mov     qword [abs VMCB12 + C_NP], 1
    mov     qword [abs VMCB12 + C_NCR3], NPT12_PML4
    mov     rax, 0xFFFFFFFF00000000 | (0xC9B << 16) | 0x08
    mov     [abs VMCB12 + S_CS], rax
    mov     rax, 0xFFFFFFFF00000000 | (0xC93 << 16) | 0x10
    mov     [abs VMCB12 + S_ES], rax
    mov     [abs VMCB12 + S_SS], rax
    mov     [abs VMCB12 + S_DS], rax
    mov     dword [abs VMCB12 + S_GDTR + 4], 23
    mov     qword [abs VMCB12 + S_GDTR + 8], 0x800
    mov     dword [abs VMCB12 + S_IDTR + 4], 0x7FF
    mov     byte [abs VMCB12 + S_CPL], 0
    mov     qword [abs VMCB12 + S_EFER], 1 << 12
    mov     eax, 0x80000011                 ; PG, ET, PE (zero-extended)
    mov     [abs VMCB12 + S_CR0], rax
    mov     qword [abs VMCB12 + S_CR3], 0x2000
    mov     qword [abs VMCB12 + S_CR4], 0x10        ; PSE
    mov     eax, 0xFFFF0FF0                 ; (zero-extended)
    mov     [abs VMCB12 + S_DR6], rax
    mov     qword [abs VMCB12 + S_DR7], 0x400
    mov     qword [abs VMCB12 + S_RFLAGS], 2
    mov     qword [abs VMCB12 + S_RIP], 0x1000
    mov     qword [abs VMCB12 + S_RSP], 0x4FF0
    mov     rax, 0x0007040600070406
    mov     [abs VMCB12 + S_GPAT], rax

    ; ---- Illegal VMCB12s: VMEXIT_INVALID -----------------------------------
    STEP    10
    mov     qword [abs VMCB12 + S_EFER], 0          ; EFER.SVME clear
    RUN
    EXPECT_EXIT -1
    mov     qword [abs VMCB12 + S_EFER], 1 << 12
    STEP    11
    mov     dword [abs VMCB12 + C_ASID], 0          ; ASID 0
    RUN
    EXPECT_EXIT -1
    mov     dword [abs VMCB12 + C_ASID], 1
    STEP    12
    mov     eax, 0x80000302                 ; "exception" vector 2
    mov     [abs VMCB12 + C_EVENTINJ], rax
    RUN
    EXPECT_EXIT -1
    mov     qword [abs VMCB12 + C_EVENTINJ], 0
    STEP    13
    mov     dword [abs VMCB12 + C_ICPT_MISC2], 6    ; no VMRUN intercept
    RUN
    EXPECT_EXIT -1
    mov     dword [abs VMCB12 + C_ICPT_MISC2], 7

    ; ---- VMSAVE / VMLOAD, INVLPGA ------------------------------------------
    STEP    14
    mov     ecx, 0xC0000102                 ; KernelGsBase
    mov     eax, 0x22223333
    mov     edx, 0x1111
    wrmsr
    mov     eax, SAVEAREA
    vmsave
    mov     rax, 0x111122223333
    cmp     [abs SAVEAREA + S_KGS], rax
    jne     fail
    mov     rax, 0x444455556666
    mov     [abs SAVEAREA + S_KGS], rax
    mov     eax, SAVEAREA
    vmload
    mov     ecx, 0xC0000102
    rdmsr
    shl     rdx, 32
    or      rax, rdx
    mov     rcx, 0x444455556666
    cmp     rax, rcx
    jne     fail
    STEP    15
    xor     eax, eax
    mov     ecx, 1
    invlpga

    ; ---- L2 ------------------------------------------------------------------
    STEP    20                              ; CPUID
    RUN
    EXPECT_EXIT EXIT_CPUID
    L2_AT   l2_cpuid
    cmp     qword [abs VMCB12 + C_EXITINTINFO], 0
    jne     fail
    cmp     qword [abs VMCB12 + S_EFER], 1 << 12    ; L2's SVME stays
    jne     fail
    L2_SKIP 2
    mov     qword [abs VMCB12 + S_RAX], 0x12345678

    STEP    21                              ; OUT DX (0x1234), AL
    RUN
    EXPECT_EXIT EXIT_IOIO
    mov     rax, [abs VMCB12 + C_EXITINFO1]
    mov     rcx, rax
    shr     rcx, 16
    cmp     cx, 0x1234
    jne     fail
    test    eax, 1                          ; OUT
    jnz     fail
    test    eax, 1 << 4                     ; 8-bit
    jz      fail
    mov     rax, [abs VMCB12 + C_EXITINFO2] ; next RIP
    cmp     rax, L2A(l2_out) + 1
    jne     fail
    mov     [abs VMCB12 + S_RIP], rax

    STEP    22                              ; RDMSR 0x10
    RUN
    EXPECT_EXIT EXIT_MSR
    cmp     ecx, 0x10                       ; L2's RCX (GPRs are shared)
    jne     fail
    cmp     qword [abs VMCB12 + C_EXITINFO1], 0
    jne     fail
    L2_SKIP 2
    mov     eax, 0xAABBCCDD
    mov     [abs VMCB12 + S_RAX], rax

    STEP    23                              ; #GP from L0, L1 intercepts #GP
    xor     edx, edx
    RUN
    EXPECT_EXIT EXIT_EXCP_GP
    L2_AT   l2_rdmsr_gp
    cmp     qword [abs VMCB12 + C_EXITINFO1], 0
    jne     fail
    mov     ecx, 0xC0000102                 ; L2 wrote KernelGsBase: L1 has it
    rdmsr
    cmp     eax, 0x5EED0002
    jne     fail
    test    edx, edx
    jnz     fail
    add     qword [abs VMCB12 + S_RIP], 2

    STEP    24                              ; #NPF at 0x5000: not in NPT12
    RUN
    EXPECT_EXIT EXIT_NPF
    cmp     qword [abs VMCB12 + C_EXITINFO2], 0x5000
    jne     fail
    test    byte [abs VMCB12 + C_EXITINFO1], 3      ; not present, read
    jnz     fail
    cmp     byte [abs VMCB12 + C_INSN_LEN], 5       ; mov eax, [0x5000]
    jb      fail
    cmp     dword [abs VMCB12 + C_INSN], 0x005000A1
    jne     fail
    cmp     byte [abs VMCB12 + C_INSN + 4], 0
    jne     fail
    mov     qword [abs NPT12_PT + 5 * 8], (L2_RAM + 0x5000) | NPT_RWU

    STEP    25                              ; VMMCALL: remap 0x3000, flush
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    L2_SKIP 3
    mov     qword [abs NPT12_PT + 3 * 8], L2_PAGE3_NEW | NPT_RWU
    mov     byte [abs VMCB12 + C_TLB_CTL], 1

    STEP    26                              ; VMMCALL: inject INTR 0x30
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    L2_SKIP 3
    mov     byte [abs VMCB12 + C_TLB_CTL], 0
    mov     eax, 0x80000030
    mov     [abs VMCB12 + C_EVENTINJ], rax
    mov     qword [abs VMCB12 + S_RSP], 0x7000      ; pushes go to page 6

    STEP    27                              ; #NPF while delivering it
    RUN
    EXPECT_EXIT EXIT_NPF
    L2_AT   l2_after_inj
    mov     rax, [abs VMCB12 + C_EXITINFO2]
    and     rax, ~0xFFF
    cmp     rax, 0x6000
    jne     fail
    test    byte [abs VMCB12 + C_EXITINFO1], 1 << 1 ; a write (the push)
    jz      fail
    mov     ecx, 0x80000030
    mov     rax, [abs VMCB12 + C_EXITINTINFO]
    cmp     rax, rcx
    jne     fail
    cmp     qword [abs VMCB12 + C_EVENTINJ], 0      ; cleared on #VMEXIT
    jne     fail
    mov     qword [abs NPT12_PT + 6 * 8], (L2_RAM + 0x6000) | NPT_RWU
    mov     [abs VMCB12 + C_EVENTINJ], rax          ; deliver it again

    STEP    28                              ; VMMCALL: the handler ran
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    cmp     qword [abs VMCB12 + C_EXITINTINFO], 0
    jne     fail
    cmp     dword [abs L2_RAM + 0x7F04], 0x30
    jne     fail
    L2_SKIP 3
    mov     byte [abs VMCB12 + C_V_IRQ], 1          ; V_IRQ
    mov     byte [abs VMCB12 + C_V_PRIO], 2
    mov     byte [abs VMCB12 + C_V_VECTOR], 0x31
    mov     byte [abs VMCB12 + C_V_TPR], 8          ; masks priority 2

    STEP    29                              ; VMMCALL: still pending
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    test    byte [abs VMCB12 + C_V_IRQ], 1
    jz      fail
    cmp     dword [abs L2_RAM + 0x7F08], 0
    jne     fail
    L2_SKIP 3
    mov     byte [abs VMCB12 + C_V_TPR], 0

    STEP    30                              ; VMMCALL: taken, V_IRQ clear
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    test    byte [abs VMCB12 + C_V_IRQ], 1
    jnz     fail
    cmp     dword [abs L2_RAM + 0x7F08], 0x31
    jne     fail
    L2_SKIP 3

    STEP    31                              ; UD2: #UD intercepted
    RUN
    EXPECT_EXIT EXIT_EXCP_UD
    L2_AT   l2_ud2
    add     qword [abs VMCB12 + S_RIP], 2

    STEP    32                              ; VMLOAD in L2
    RUN
    EXPECT_EXIT EXIT_VMLOAD
    cmp     dword [abs L2_RAM + 0x7F0C], 3  ; INT3 went to L2's IDT
    jne     fail
    L2_SKIP 3

    STEP    33                              ; VMRUN in L2
    RUN
    EXPECT_EXIT EXIT_VMRUN
    L2_SKIP 3

    STEP    34                              ; HLT after L2's MMIO
    RUN
    EXPECT_EXIT EXIT_HLT
    L2_AT   l2_done
    cmp     dword [abs L2_RAM + 0x7F00], 0  ; L2 found nothing wrong
    jne     fail
    L2_SKIP 1

    ; ---- Decode assists ------------------------------------------------------
    ; (RIP is moved on by hand: NRIP save is not what these steps check)
    mov     dword [abs VMCB12 + C_ICPT_CR], (1 << 0) | (1 << (16 + 3))
    mov     dword [abs VMCB12 + C_ICPT_DR], 1 << (16 + 7)
    or      dword [abs VMCB12 + C_ICPT_MISC1], (1 << 21) | (1 << 25)
    or      dword [abs VMCB12 + C_ICPT_EXC], 1 << 14
    STEP    35                              ; MOV CR3, EBP
    RUN
    EXPECT_EXIT EXIT_WRITE_CR3
    L2_AT   l2_movcr3
    mov     rax, (1 << 63) | 5
    cmp     [abs VMCB12 + C_EXITINFO1], rax
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3
    STEP    36                              ; MOV EDI, CR0
    RUN
    EXPECT_EXIT EXIT_READ_CR0
    L2_AT   l2_movcr0
    mov     rax, (1 << 63) | 7
    cmp     [abs VMCB12 + C_EXITINFO1], rax
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3
    STEP    37                              ; SMSW EAX: not a MOV
    RUN
    EXPECT_EXIT EXIT_READ_CR0
    L2_AT   l2_smsw
    cmp     qword [abs VMCB12 + C_EXITINFO1], 0
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3
    STEP    38                              ; MOV DR7, EDX
    RUN
    EXPECT_EXIT EXIT_WRITE_DR7
    L2_AT   l2_movdr7
    mov     rax, (1 << 63) | 2
    cmp     [abs VMCB12 + C_EXITINFO1], rax
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3
    STEP    39                              ; INT 0x42
    RUN
    EXPECT_EXIT EXIT_SWINT
    L2_AT   l2_int
    cmp     qword [abs VMCB12 + C_EXITINFO1], 0x42
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 2
    STEP    40                              ; INVLPG [EBX + ESI*4 + 0x10]
    RUN
    EXPECT_EXIT EXIT_INVLPG
    L2_AT   l2_invlpg
    cmp     qword [abs VMCB12 + C_EXITINFO1], 0x3000 + 2 * 4 + 0x10
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 5
    STEP    41                              ; #PF: the instruction bytes
    RUN
    EXPECT_EXIT EXIT_EXCP_PF
    L2_AT   l2_pf
    cmp     qword [abs VMCB12 + C_EXITINFO2], 0x400000
    jne     fail
    cmp     qword [abs VMCB12 + C_EXITINFO1], 0     ; read, not present
    jne     fail
    cmp     byte [abs VMCB12 + C_INSN_LEN], 5       ; mov eax, [0x400000]
    jb      fail
    cmp     dword [abs VMCB12 + C_INSN], 0x400000A1
    jne     fail
    cmp     byte [abs VMCB12 + C_INSN + 4], 0
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 5
    mov     dword [abs VMCB12 + C_ICPT_CR], 0
    mov     dword [abs VMCB12 + C_ICPT_DR], 0
    and     dword [abs VMCB12 + C_ICPT_MISC1], ~((1 << 21) | (1 << 25))
    and     dword [abs VMCB12 + C_ICPT_EXC], ~(1 << 14)

    ; ---- Virtual GIF ---------------------------------------------------------
    or      byte [abs VMCB12 + C_V_MASKING], 1 << 1 ; V_GIF_ENABLE
    or      byte [abs VMCB12 + C_V_IRQ], 1 << 1     ; V_GIF
    STEP    42                              ; CLGI, VMMCALL
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    L2_AT   l2_vgif_clear
    cmp     byte [abs VMCB12 + C_V_IRQ], 0          ; V_GIF clear
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3
    mov     byte [abs VMCB12 + C_V_IRQ], 1          ; V_IRQ, V_GIF still clear
    mov     byte [abs VMCB12 + C_V_PRIO], 2
    mov     byte [abs VMCB12 + C_V_VECTOR], 0x32
    STEP    43                              ; STI: V_GIF holds V_IRQ
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    L2_AT   l2_vgif_held
    cmp     byte [abs VMCB12 + C_V_IRQ], 1          ; pending, V_GIF clear
    jne     fail
    cmp     dword [abs L2_RAM + 0x7F10], 0
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3
    STEP    44                              ; STGI, STI: taken
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    L2_AT   l2_vgif_taken
    cmp     byte [abs VMCB12 + C_V_IRQ], 1 << 1     ; V_GIF, V_IRQ clear
    jne     fail
    cmp     dword [abs L2_RAM + 0x7F10], 0x32
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3

    ; ---- Virtual VMLOAD/VMSAVE -------------------------------------------------
    and     dword [abs VMCB12 + C_ICPT_MISC2], ~(1 << 2)    ; VMLOAD
    or      byte [abs VMCB12 + C_VIRT_VMLOAD], 1 << 1
    STEP    45                              ; VMSAVE at 0x9000: #NPF
    RUN
    EXPECT_EXIT EXIT_NPF
    L2_AT   l2_vmsave_npf
    cmp     qword [abs VMCB12 + C_EXITINFO2], 0x9000
    jne     fail
    test    byte [abs VMCB12 + C_EXITINFO1], 1 << 1 ; a write
    jz      fail
    cmp     dword [abs L2_RAM + 0x7000 + S_KGS], 0xABCD0002
    jne     fail
    mov     qword [abs NPT12_PT + 9 * 8], VVM_PAGE | NPT_RWU
    STEP    46                              ; VMMCALL: saved at L1 0x58000
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    L2_AT   l2_vvm_done
    cmp     dword [abs VVM_PAGE + S_KGS], 0xABCD0002
    jne     fail
    cmp     dword [abs VVM_PAGE + S_KGS + 4], 0
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3

    ; ---- vNMI ----------------------------------------------------------------
    or      byte [abs VMCB12 + C_V_MASKING], 1 << 2 ; V_NMI_ENABLE
    or      byte [abs VMCB12 + C_V_IRQ], 1 << 3     ; V_NMI
    STEP    47                              ; in L2's NMI handler
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    L2_AT   l2_nmi_vmmcall
    mov     al, [abs VMCB12 + C_V_IRQ]
    and     al, 0x18
    cmp     al, 1 << 4                      ; V_NMI_MASK, V_NMI clear
    jne     fail
    cmp     dword [abs L2_RAM + 0x7F14], 1
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3
    or      byte [abs VMCB12 + C_V_IRQ], 1 << 3     ; another, while masked
    STEP    48                              ; both taken, one at a time
    RUN
    EXPECT_EXIT EXIT_VMMCALL
    L2_AT   l2_nmi_done
    test    byte [abs VMCB12 + C_V_IRQ], 0x18
    jnz     fail
    cmp     dword [abs L2_RAM + 0x7F14], 2
    jne     fail
    cmp     dword [abs L2_RAM + 0x7F00], 0  ; no NMI inside the handler
    jne     fail
    add     qword [abs VMCB12 + S_RIP], 3
    STEP    49                              ; HLT
    RUN
    EXPECT_EXIT EXIT_HLT
    L2_AT   l2_end
    cmp     dword [abs L2_RAM + 0x7F00], 0
    jne     fail

    ; ---- Done ----------------------------------------------------------------
    STEP    50
    mov     dword [abs R_MAGIC], RESULT_MAGIC
    mov     eax, 1                          ; HYPERCALL_EXIT
    vmmcall
    jmp     fail

fail:
    hlt
    jmp     fail

; L1 exception handlers: record the vector, return to R_RESUME
l1_isr_ud:
    mov     dword [abs R_FAULT], 6
    mov     rax, [abs R_RESUME]
    mov     [rsp], rax
    iretq
l1_isr_gp:
    mov     dword [abs R_FAULT], 13
    add     rsp, 8                          ; error code
    mov     rax, [abs R_RESUME]
    mov     [rsp], rax
    iretq
nsvm_test_l1_end:

; ---------------------------------------------------------------------------
; L2: 32-bit protected mode, identity paging, at L2 0x1000. Linear and
; L2 physical addresses are the same. Its GPRs are shared with L1: it keeps nothing in them
; across an exit L1 handles.
; ---------------------------------------------------------------------------
bits 32
align 16
nsvm_test_l2_start:
    xor     eax, eax
    xor     ecx, ecx
l2_cpuid:
    cpuid                                   ; L1: EAX = 0x12345678
    cmp     eax, 0x12345678
    jne     l2_fail
    mov     dx, 0x1234
l2_out:
    out     dx, al                          ; L1 (IOPM)
    out     0x80, al                        ; L0 (IOPM bit clear)
    mov     ecx, 0x10
    rdmsr                                   ; L1 (MSRPM): EAX = 0xAABBCCDD
    cmp     eax, 0xAABBCCDD
    jne     l2_fail
    mov     ecx, 0xC0000102                 ; KernelGsBase: passed through
    mov     eax, 0x5EED0002
    xor     edx, edx
    wrmsr
    xor     eax, eax
    rdmsr
    cmp     eax, 0x5EED0002
    jne     l2_fail
    mov     ecx, 0x1B                       ; APIC_BASE: L0's
    rdmsr
    and     eax, 0xFFFFF000
    cmp     eax, 0xFEE00000
    jne     l2_fail
    mov     ecx, 0x1D9                      ; DEBUGCTL: L0's #GP, L1's exit
l2_rdmsr_gp:
    rdmsr
    mov     eax, [0x5000]                   ; #NPF to L1, which maps it
    cmp     eax, 0xC0FFEE05
    jne     l2_fail
    mov     eax, [0x3000]
    cmp     eax, 0x11111111
    jne     l2_fail
    vmmcall                                 ; L1 remaps 0x3000, TLB_CONTROL
    mov     eax, [0x3000]
    cmp     eax, 0x22222222
    jne     l2_fail
    vmmcall                                 ; L1 injects INTR 0x30
l2_after_inj:
    cmp     dword [0x7F04], 0x30
    jne     l2_fail
    vmmcall                                 ; L1: V_IRQ, V_TPR masks it
    sti
    nop
    nop
    nop
    cli
    vmmcall                                 ; L1: V_TPR 0
    sti
    nop
    nop
    nop
    cli
    cmp     dword [0x7F08], 0x31
    jne     l2_fail
    vmmcall
l2_ud2:
    ud2
    int3                                    ; not intercepted: L2's handler
    mov     eax, 0x2000
    vmload                                  ; L1
    mov     eax, 0x3000
    vmrun                                   ; L1
    mov     ebx, 0x8000                     ; NPT12 -> L1 0xA00000: L0 MMIO
    mov     eax, [ebx]
    cmp     eax, 0xCAFEBABE
    jne     l2_fail
    mov     dword [ebx + 4], 0x12345678
l2_done:
    hlt                                     ; L1
    mov     ebp, 0x2000
l2_movcr3:
    mov     cr3, ebp                        ; L1: MOV, GPR 5
l2_movcr0:
    mov     edi, cr0                        ; L1: MOV, GPR 7
l2_smsw:
    smsw    eax                             ; L1: 0
l2_movdr7:
    mov     dr7, edx                        ; L1: MOV, GPR 2
l2_int:
    int     0x42                            ; L1: 0x42
    mov     ebx, 0x3000
    mov     esi, 2
l2_invlpg:
    invlpg  [ebx + esi * 4 + 0x10]          ; L1: 0x3018
l2_pf:
    mov     eax, [0x400000]                 ; L1: #PF (no PDE 1)
    clgi                                    ; V_GIF clear (L0)
l2_vgif_clear:
    vmmcall                                 ; L1: V_IRQ 0x32
    sti
    nop
    nop
    nop
    cli
l2_vgif_held:
    vmmcall                                 ; L1: still pending
    stgi                                    ; V_GIF set (L0): V_IRQ back
    sti
    nop
    nop
    nop
    cli
l2_vgif_taken:
    vmmcall                                 ; L1: taken
    mov     ecx, 0xC0000102                 ; KernelGsBase
    mov     eax, 0xABCD0001
    xor     edx, edx
    wrmsr
    mov     eax, 0x7000
    vmsave                                  ; L0 (virtual): to L2 0x7000
    cmp     dword [0x7620], 0xABCD0001
    jne     l2_fail
    mov     dword [0x7620], 0xABCD0002
    mov     eax, 0x7000
    vmload                                  ; L0 (virtual)
    mov     ecx, 0xC0000102
    rdmsr
    cmp     eax, 0xABCD0002
    jne     l2_fail
    mov     eax, 0x9000
l2_vmsave_npf:
    vmsave                                  ; #NPF to L1, then L0
l2_vvm_done:
    vmmcall                                 ; L1: V_NMI (taken right after)
    nop
    nop
l2_nmi_done:
    vmmcall                                 ; L1: both NMIs ran
l2_end:
    hlt
l2_fail:
    mov     dword [0x7F00], 0xBAD
    hlt
    jmp     l2_fail
l2_isr3:
    mov     dword [0x7F0C], 3
    iretd
l2_isr30:
    mov     dword [0x7F04], 0x30
    iretd
l2_isr31:
    mov     dword [0x7F08], 0x31
    iretd
l2_isr32:
    mov     dword [0x7F10], 0x32
    iretd
l2_nmi:                                     ; vNMI: count, never nested
    cmp     dword [0x7F18], 0
    jne     l2_nmi_nested
    mov     dword [0x7F18], 1
    inc     dword [0x7F14]
    cmp     dword [0x7F14], 1
    jne     l2_nmi_out
l2_nmi_vmmcall:
    vmmcall                                 ; L1: masked; V_NMI again
    nop
l2_nmi_out:
    mov     dword [0x7F18], 0
    iretd
l2_nmi_nested:
    mov     dword [0x7F00], 0xBAD2
    iretd
nsvm_test_l2_end:

; ---------------------------------------------------------------------------
; SVM Test 16: the same L1 on two vCPUs at once (L0 alternates them exit
; by exit), each with its own VM_HSAVE_PA, VMCB12 and ASID. L0 starts it at
; 0x20000 with RBX = vCPU number n. Per vCPU, at SMP_BASE + n * 0x10000:
; VMCB12 (+0), result (+0x1000: magic, step, L2 exit count), hsave
; (+0x2000), stack top (+0x4000). L2 runs 64-bit on L1's page tables,
; without nested paging (L2 addresses are L1's): CPUID, VMMCALL, HLT, at
; SMP_L2 (copied by L0), SMP_ROUNDS times. R15 holds the base (L2 does not
; touch it).
; ---------------------------------------------------------------------------
bits 64
SMP_BASE        equ 0x60000
SMP_L2          equ 0x30000
SMP_ROUNDS      equ 8
SMP_MAGIC       equ 0x504D5353      ; "SSMP"

%macro SSTEP 1
    mov     dword [r15 + 0x1004], %1
%endmacro

%macro SRUN 0
    mov     qword [r15 + C_EXITCODE], 0x5A5A
    clgi
    mov     rax, r15
    vmrun
    stgi
%endmacro

%macro SEXPECT 1
    cmp     qword [r15 + C_EXITCODE], %1
    jne     smp_fail
%endmacro

align 16
global nsvm_smp_start
global nsvm_smp_end
global nsvm_smp_l2_start
global nsvm_smp_l2_end
nsvm_smp_start:
    mov     r15, rbx
    shl     r15, 16
    add     r15, SMP_BASE
    lea     rsp, [r15 + 0x4000]
    SSTEP   1
    mov     ecx, 0xC0000080                 ; EFER.SVME
    rdmsr
    bts     eax, 12
    wrmsr
    mov     ecx, 0xC0010117                 ; VM_HSAVE_PA
    lea     rax, [r15 + 0x2000]
    xor     edx, edx
    wrmsr
    rdmsr
    lea     rcx, [r15 + 0x2000]
    cmp     rax, rcx
    jne     smp_fail

    SSTEP   2                               ; VMCB12: L2 like L1, no NP
    cld
    mov     rdi, r15
    xor     eax, eax
    mov     ecx, 0x1000 / 8
    rep stosq
    mov     dword [r15 + C_ICPT_MISC1], (1 << 18) | (1 << 24)   ; CPUID, HLT
    mov     dword [r15 + C_ICPT_MISC2], 3                       ; VMRUN, VMMCALL
    mov     eax, ebx                        ; ASID n + 1
    inc     eax
    mov     [r15 + C_ASID], eax
    mov     rax, 0xFFFFFFFF00000000 | (0x29B << 16) | 0x08
    mov     [r15 + S_CS], rax
    mov     rax, 0xFFFFFFFF00000000 | (0xC93 << 16) | 0x10
    mov     [r15 + S_ES], rax
    mov     [r15 + S_SS], rax
    mov     [r15 + S_DS], rax
    mov     qword [r15 + S_EFER], (1 << 12) | (1 << 10) | (1 << 8)
    mov     rax, cr0
    mov     [r15 + S_CR0], rax
    mov     rax, cr3
    mov     [r15 + S_CR3], rax
    mov     rax, cr4
    mov     [r15 + S_CR4], rax
    mov     eax, 0xFFFF0FF0
    mov     [r15 + S_DR6], rax
    mov     qword [r15 + S_DR7], 0x400
    mov     qword [r15 + S_RFLAGS], 2
    lea     rax, [r15 + 0x3800]
    mov     [r15 + S_RSP], rax
    mov     rax, 0x0007040600070406
    mov     [r15 + S_GPAT], rax

    mov     r14d, SMP_ROUNDS
smp_round:
    SSTEP   3
    mov     qword [r15 + S_RIP], SMP_L2
    SRUN
    SEXPECT EXIT_CPUID
    add     qword [r15 + S_RIP], 2
    SSTEP   4
    SRUN
    SEXPECT EXIT_VMMCALL
    add     qword [r15 + S_RIP], 3
    SSTEP   5
    SRUN
    SEXPECT EXIT_HLT
    add     dword [r15 + 0x1008], 3
    dec     r14d
    jnz     smp_round

    SSTEP   6
    mov     dword [r15 + 0x1000], SMP_MAGIC
    mov     eax, 1                          ; HYPERCALL_EXIT
    vmmcall
smp_fail:
    hlt
    jmp     smp_fail
nsvm_smp_end:

nsvm_smp_l2_start:
    xor     eax, eax
    cpuid
    vmmcall
    hlt
nsvm_smp_l2_end:

section .note.GNU-stack noalloc noexec nowrite progbits
