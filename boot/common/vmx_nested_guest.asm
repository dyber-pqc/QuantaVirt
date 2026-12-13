; ===========================================================================
; QuantaVirt Hypervisor - Nested VMX self-test: the L1 guest hypervisor
; File: boot/common/vmx_nested_guest.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
; A tiny guest hypervisor that VMX Test 13 (boot/common/vmx_guest_test.c)
; copies to 0x20000 and runs as L1: 64-bit, paging on (identity map of the
; first 16 MiB), CPL 0, on the nested VMX of boot/common/vmx_nested.c.
;
; It checks the VMX instructions' architectural results (VMsucceed,
; VMfailInvalid, VMfailValid and its error number), launches a real-mode L2
; on EPT12, and handles the L2 exits reflected to it:
;   exit 1  VM-entry failure (invalid guest state, reason 0x80000021):
;           first RFLAGS (qualification 0), then a VMCS link pointer to
;           a region with the wrong revision (qualification 4)
;   exit 2  CPUID
;   exit 3  HLT      (L1 remaps an EPT12 page, INVEPT, INVVPID)
;   exit 4  EPT violation at L2 GPA 0x5000 (not mapped in EPT12)
;   exit 5  HLT      (L2 read the page L1 mapped in exit 4)
; Then the phase-2 tests, each reporting a bit in RESULT+32 (passed) or
; RESULT+36 (skipped: the capability MSRs do not offer the feature):
;   bit 0  MSR areas: a VM-entry MSR-load failure at entry 2 (reason
;          0x80000022, qualification 2), then L2's SYSENTER_CS from the
;          entry load, stored by the exit store, L1's from the exit load
;   bit 1  VMX-preemption timer: L2 spins, exit 52, saved value 0
;   bit 2  EPT A/D: accessed flags on the walk, dirty only on the written page
;   bit 3  EPT execute-only: L2 runs code on an X-only page, a read of it
;          is an EPT violation with permissions X in the qualification
;   bit 4  L0 MMIO behind EPT12: L1 maps L2 0x7000 to L1 0xA00000, which
;          is L0's MMIO test device; L2 reads 0xCAFEBABE and stores
;          0x12345678 there (L0 checks the device got it)
;   bit 5  EPT12 misconfiguration (write without read) is reflected to L1
;   bit 6  VMX instructions in L2: L2 in 32-bit protected mode runs VMXON
;          [0x3000] and VMREAD EAX, ECX; both exit to L1 with the reason,
;          displacement, length and instruction information
;   bit 7  VMCS shadowing: VMLAUNCH of a shadow VMCS fails; L2's VMREAD
;          and VMWRITE of shadowed fields go to the shadow VMCS without an
;          exit; a field whose bitmap bit is 1 exits to L1
;   bit 8  TPR shadow and APIC-access virtualization: L2 writes 0x10 to
;          the TPR through L1's APIC-access page; the processor puts it in
;          L1's virtual-APIC page and, below L1's threshold, exits to L1
;          (reason 43); a read at offset 0x30 is an APIC-access exit (44)
;   bit 9  APIC-register virtualization: L2 reads the virtual APIC ID from
;          L1's virtual-APIC page without an exit; its write to the divide
;          configuration lands in the page and is an APIC-write exit (56)
; L2 then runs in real mode, its interrupts through the IVT at L2 0:
;   bit 10 virtual-interrupt delivery: L1 sets VIRR and RVI for vector
;          0x51; L2 takes it at VM entry, its EOI (APIC-access page) is
;          virtualized and, with the EOI-exit bitmap bit, an EOI-induced
;          exit (45) to L1 with the vector
;   bit 11 virtualize x2APIC mode: L2's RDMSR of the TPR and APIC ID and
;          WRMSR of the TPR use L1's virtual-APIC page; its self-IPI
;          (WRMSR 83FH) of vector 0x52 is delivered, its EOI (WRMSR 80BH)
;          is an EOI-induced exit
;   bit 12 posted interrupts: L2 has L0 raise L1's notification vector
;          (test port 0x5F0); the descriptor's vector 0x53 reaches L2
;   bit 13 posted interrupts from another vCPU: L1 stops (HLT, step 151)
;          and L0 runs a second vCPU of this L1 (nvmx_pi_send) that posts
;          vector 0x54 and sends the notification vector to this vCPU,
;          where it stays pending (IF=0) until L1 enters L2
; Then VMCLEAR, VMXOFF and VMCALL 1. Any failure stores its step number
; and executes HLT (VMX Test 13 then reports the step).
;
; The code is data to the hypervisor (.rodata): it runs only inside L1 and
; uses no CALL/RET or indirect branches.
; ===========================================================================

bits 64
default rel

; L1 physical (= linear) layout
L1_BASE         equ 0x20000         ; this code (L1_CODE_MAX)
L1_CODE_MAX     equ 0x3000          ; this code: < 12 KiB
HOST_STACK      equ 0x2E000         ; HOST_RSP of VMCS12 (the L1 code never
                                    ; pushes: stack 0x2D000-0x2DFFF)
VMXON_REGION    equ 0x23000
VMCS12_REGION   equ 0x24000
BAD_REGION      equ 0x25000         ; wrong revision
EPT12_PML4      equ 0x26000
EPT12_PDPT      equ 0x27000
EPT12_PD        equ 0x28000
EPT12_PT        equ 0x29000
SCRATCH         equ 0x2E000         ; memory operands
RESULT          equ 0x2F000         ; +0 magic, +4 step, +8 exits, +16 L2 RAX,
                                    ; +24 link-pointer entry failure seen,
                                    ; +28 phase-1 exits, +32 passed bits,
                                    ; +36 skipped bits, +40 phase-2 handler,
                                    ; +44 last exit reason, +48 its qualification,
                                    ; +52 its L2 RIP
MSR_AREAS       equ 0x37000         ; MSR-load/store areas
SHADOW_VMCS     equ 0x38000         ; shadow VMCS (indicator bit 31)
VMREAD_BM       equ 0x39000
VMWRITE_BM      equ 0x3A000
VAPIC_PAGE      equ 0x3B000         ; virtual-APIC page
APIC_ACCESS     equ 0x3C000         ; APIC-access page (L2 0xA000)
MSR_BITMAP      equ 0x3D000         ; all zero: no RDMSR/WRMSR exits
PID             equ 0x3E000         ; posted-interrupt descriptor
PI_NV           equ 0xF2            ; L1's notification vector
IPI_PORT        equ 0x5F0           ; L0 test port: OUT (vCPU << 8) | vector
L2_BASE         equ 0x30000         ; L2 GPA 0 -> L1 0x30000

; SCRATCH slots
P_VMXON         equ SCRATCH + 0x00  ; 0x23000
P_VMCS          equ SCRATCH + 0x08  ; 0x24000
P_BADREV        equ SCRATCH + 0x10  ; 0x25000
P_MISALIGNED    equ SCRATCH + 0x18  ; 0x23008
P_VMPTRST       equ SCRATCH + 0x100
P_MEMVAL        equ SCRATCH + 0x200 ; VMWRITE source
P_MEMOUT        equ SCRATCH + 0x208 ; VMREAD destination
D_INVEPT        equ SCRATCH + 0x300 ; { EPTP12, 0 }
D_INVVPID1      equ SCRATCH + 0x320 ; { VPID 1, 0 }
D_INVVPID0      equ SCRATCH + 0x340 ; { VPID 0, 0 }
P_SPLIT         equ SCRATCH + 0xFFC ; 0x24000 across the page boundary
P_SHADOW        equ SCRATCH + 0x400 ; 0x38000

RESULT_MAGIC    equ 0x5453454E      ; "NEST"
NVMX_REVISION   equ 0x4E565831
EPTP12          equ EPT12_PML4 | (3 << 3) | 6   ; 4-level walk, WB
EPT_RWX_WB      equ 0x37

; VMCS field encodings
F_VPID          equ 0x0000
F_EPTP_INDEX    equ 0x0004          ; (#VE: not supported)
F_GUEST_ES_SEL  equ 0x0800
F_HOST_ES_SEL   equ 0x0C00
F_HOST_CS_SEL   equ 0x0C02
F_HOST_SS_SEL   equ 0x0C04
F_HOST_DS_SEL   equ 0x0C06
F_HOST_TR_SEL   equ 0x0C0C
F_EXIT_STORE_A  equ 0x2006
F_EXIT_LOAD_A   equ 0x2008
F_ENTRY_LOAD_A  equ 0x200A
F_EPTP          equ 0x201A
F_VMREAD_BM     equ 0x2026
F_VMWRITE_BM    equ 0x2028
F_VAPIC         equ 0x2012
F_MSR_BM        equ 0x2004
F_PI_NV         equ 0x0002
F_PI_DESC       equ 0x2016
F_EOI_EXIT1     equ 0x201E          ; vectors 64-127
F_INTR_STATUS   equ 0x0810
F_APIC_ACCESS   equ 0x2014
F_TPR_THRESHOLD equ 0x401C
F_GUEST_PHYS    equ 0x2400
F_LINK_PTR      equ 0x2800
F_PIN           equ 0x4000
F_PROC          equ 0x4002
F_EXIT_CTLS     equ 0x400C
F_EXIT_STORE_N  equ 0x400E
F_EXIT_LOAD_N   equ 0x4010
F_ENTRY_LOAD_N  equ 0x4014
F_ENTRY_CTLS    equ 0x4012
F_PROC2         equ 0x401E
F_INSTR_ERROR   equ 0x4400
F_EXIT_REASON   equ 0x4402
F_EXIT_LEN      equ 0x440C
F_EXIT_INFO     equ 0x440E
F_GUEST_LIMIT   equ 0x4800          ; + 2 * segment (ES CS SS DS FS GS LDTR TR)
F_GDTR_LIMIT    equ 0x4810
F_IDTR_LIMIT    equ 0x4812
F_IDTR_BASE     equ 0x6818
F_GUEST_ES_BASE equ 0x6806          ; + 2 * segment
F_GUEST_AR      equ 0x4814          ; + 2 * segment
F_GUEST_SYSCS   equ 0x482A
F_TIMER         equ 0x482E
F_CR4_MASK      equ 0x6002
F_CR4_SHADOW    equ 0x6006
F_EXIT_QUAL     equ 0x6400
F_GUEST_CR0     equ 0x6800
F_GUEST_CR3     equ 0x6802
F_GUEST_CR4     equ 0x6804
F_GUEST_DR7     equ 0x681A
F_GUEST_RSP     equ 0x681C
F_GUEST_RIP     equ 0x681E
F_GUEST_RFLAGS  equ 0x6820
F_HOST_CR0      equ 0x6C00
F_HOST_CR3      equ 0x6C02
F_HOST_CR4      equ 0x6C04
F_HOST_RSP      equ 0x6C14
F_HOST_RIP      equ 0x6C16

; ---------------------------------------------------------------------------
; Helpers (macros: no CALL/RET)
; ---------------------------------------------------------------------------

%macro STEP 1
    mov     dword [abs RESULT + 4], %1
%endmacro

; VMWRITE field, value; must VMsucceed
%macro VMW 2
    mov     edx, %1
    mov     rax, %2
    vmwrite rdx, rax
    jbe     fail
%endmacro

; VMREAD field -> rax; must VMsucceed
%macro VMR 1
    mov     edx, %1
    vmread  rax, rdx
    jbe     fail
%endmacro

; The last VMX instruction must have failed with VMfailValid(n)
%macro EXPECT_FAIL_VALID 1
    jnz     fail
    jc      fail
    mov     edx, F_INSTR_ERROR
    vmread  rax, rdx
    jbe     fail
    cmp     eax, %1
    jne     fail
%endmacro

; rax = (desired | allowed0) & allowed1 from capability MSR %2
%macro ADJ_CTL 2
    mov     ecx, %2
    rdmsr
    or      eax, %1
    and     eax, edx
%endmacro

section .rodata
align 16

global nvmx_test_l1_start
global nvmx_test_l1_end
global nvmx_test_l2_start
global nvmx_test_l2_end
global nvmx_smp_start
global nvmx_smp_end
global nvmx_smp_b

nvmx_test_l1_start:
    ; ---- Discovery -------------------------------------------------------
    STEP    1                       ; CPUID.1:ECX.VMX
    mov     eax, 1
    xor     ecx, ecx
    cpuid
    bt      ecx, 5
    jnc     fail

    STEP    2                       ; IA32_FEATURE_CONTROL: locked, VMX on
    mov     ecx, 0x3A
    rdmsr
    and     eax, 5
    cmp     eax, 5
    jne     fail

    STEP    3                       ; IA32_VMX_BASIC: revision, 4 KiB region
    mov     ecx, 0x480
    rdmsr
    cmp     eax, NVMX_REVISION
    jne     fail
    bt      edx, 55 - 32            ; the TRUE_* capability MSRs exist
    jnc     fail
    and     edx, 0x1FFF
    cmp     edx, 0x1000
    jne     fail
    STEP    3                       ; TRUE_PROCBASED_CTLS: CR3-load/store
    mov     ecx, 0x48E              ; exiting may be 0 (PROCBASED: must be 1)
    rdmsr
    test    eax, (1 << 15) | (1 << 16)
    jnz     fail
    mov     ecx, 0x482
    rdmsr
    and     eax, (1 << 15) | (1 << 16)
    cmp     eax, (1 << 15) | (1 << 16)
    jne     fail
    mov     ecx, 0x490              ; TRUE_ENTRY_CTLS: load debug controls
    rdmsr                           ; may be 0
    test    eax, 1 << 2
    jnz     fail

    STEP    4                       ; CR4.VMXE
    mov     rax, cr4
    bts     rax, 13
    mov     cr4, rax
    mov     rax, cr4
    bt      rax, 13
    jnc     fail

    ; ---- Memory ----------------------------------------------------------
    STEP    5
    cld
    xor     eax, eax
    mov     edi, VMXON_REGION       ; VMXON, VMCS12, bad region, EPT12
    mov     ecx, (EPT12_PT + 0x1000 - VMXON_REGION) / 8
    rep stosq
    mov     edi, SCRATCH            ; scratch and result pages
    mov     ecx, 0x2000 / 8
    rep stosq
    mov     edi, L2_BASE            ; L2 memory 0x30000-0x35FFF, MSR areas,
    mov     ecx, 0xF000 / 8         ; shadow VMCS, bitmaps, APIC pages, PID
    rep stosq
    STEP    5                       ; (the stores above cleared it)

    mov     dword [abs VMXON_REGION], NVMX_REVISION
    mov     dword [abs VMCS12_REGION], NVMX_REVISION
    mov     dword [abs BAD_REGION], 0x12345678
    mov     qword [abs P_VMXON], VMXON_REGION
    mov     qword [abs P_VMCS], VMCS12_REGION
    mov     qword [abs P_BADREV], BAD_REGION
    mov     qword [abs P_MISALIGNED], VMXON_REGION + 8
    mov     rax, VMCS12_REGION
    mov     [abs P_SPLIT], rax
    mov     qword [abs P_MEMVAL], 0x12345
    mov     qword [abs D_INVEPT], EPTP12
    mov     qword [abs D_INVVPID1], 1

    ; EPT12: L2 0x0000-0x2FFF -> L1 0x30000-0x32FFF
    mov     qword [abs EPT12_PML4], EPT12_PDPT | 7
    mov     qword [abs EPT12_PDPT], EPT12_PD | 7
    mov     qword [abs EPT12_PD], EPT12_PT | 7
    mov     qword [abs EPT12_PT + 0 * 8], (L2_BASE + 0x0000) | EPT_RWX_WB
    mov     qword [abs EPT12_PT + 1 * 8], (L2_BASE + 0x1000) | EPT_RWX_WB
    mov     qword [abs EPT12_PT + 2 * 8], (L2_BASE + 0x2000) | EPT_RWX_WB
    mov     word  [abs L2_BASE + 0x5000], 0x5A5A    ; mapped later, in exit 4

    lea     rsi, [nvmx_test_l2_start]               ; L2 code -> L2 GPA 0x1000
    mov     edi, L2_BASE + 0x1000
    mov     ecx, nvmx_test_l2_end - nvmx_test_l2_start
    rep movsb

    ; ---- VMXON -----------------------------------------------------------
    STEP    6                       ; misaligned region: VMfailInvalid
    vmxon   [abs P_MISALIGNED]
    jnc     fail
    STEP    7                       ; wrong revision: VMfailInvalid
    vmxon   [abs P_BADREV]
    jnc     fail
    STEP    8
    vmxon   [abs P_VMXON]
    jbe     fail
    STEP    9                       ; VMXON in VMX root, no current VMCS
    vmxon   [abs P_VMXON]
    jnc     fail

    ; ---- Current-VMCS pointer --------------------------------------------
    STEP    10                      ; no current VMCS: VMPTRST stores -1
    vmptrst [abs P_VMPTRST]
    jbe     fail
    cmp     qword [abs P_VMPTRST], -1
    jne     fail
    STEP    11
    vmclear [abs P_VMCS]
    jbe     fail
    STEP    12                      ; operand split across two pages
    vmptrld [abs P_SPLIT]
    jbe     fail
    STEP    13
    vmptrst [abs P_VMPTRST]
    jbe     fail
    cmp     qword [abs P_VMPTRST], VMCS12_REGION
    jne     fail
    STEP    14                      ; VMPTRLD of the VMXON region
    vmptrld [abs P_VMXON]
    EXPECT_FAIL_VALID 10
    STEP    15                      ; VMPTRLD with the wrong revision
    vmptrld [abs P_BADREV]
    EXPECT_FAIL_VALID 11
    STEP    16                      ; VMCLEAR of a misaligned address
    vmclear [abs P_MISALIGNED]
    EXPECT_FAIL_VALID 2
    STEP    17                      ; VMCLEAR of the VMXON region
    vmclear [abs P_VMXON]
    EXPECT_FAIL_VALID 3

    ; ---- VMREAD / VMWRITE ------------------------------------------------
    STEP    18                      ; read-only field
    mov     edx, F_EXIT_REASON
    xor     eax, eax
    vmwrite rdx, rax
    EXPECT_FAIL_VALID 13
    STEP    19                      ; unsupported field
    mov     edx, F_EPTP_INDEX
    vmread  rax, rdx
    EXPECT_FAIL_VALID 12
    STEP    20                      ; memory operands, 16-bit field truncation
    mov     edx, F_GUEST_ES_SEL
    vmwrite rdx, [abs P_MEMVAL]
    jbe     fail
    vmread  [abs P_MEMOUT], rdx
    jbe     fail
    cmp     qword [abs P_MEMOUT], 0x2345
    jne     fail
    STEP    21                      ; VMRESUME of a clear VMCS
    vmresume
    EXPECT_FAIL_VALID 5
    STEP    22                      ; VMCALL in VMX root operation
    vmcall
    EXPECT_FAIL_VALID 1

    ; ---- VMCS12 ----------------------------------------------------------
    STEP    23                      ; controls from the TRUE_* MSRs: no
    ADJ_CTL 0x1, 0x48D              ; CR3 exiting, no debug-control load/save
    mov     r12d, eax               ; pin: external-interrupt exiting
    VMW     F_PIN, r12
    ADJ_CTL (1 << 7) | (1 << 31), 0x48E     ; proc: HLT, secondary
    VMW     F_PROC, rax
    ADJ_CTL (1 << 1) | (1 << 5) | (1 << 7), 0x48B  ; proc2: EPT, VPID, UG
    VMW     F_PROC2, rax
    ADJ_CTL (1 << 9), 0x48F         ; exit: host address-space size
    VMW     F_EXIT_CTLS, rax
    ADJ_CTL 0, 0x490                ; entry: (L2 is not 64-bit)
    VMW     F_ENTRY_CTLS, rax
    VMW     F_VPID, 1
    VMW     F_EPTP, EPTP12
    VMW     F_LINK_PTR, -1
    VMW     F_CR4_MASK, 0x2000      ; L1 owns CR4.VMXE, L2 reads 0
    VMW     F_CR4_SHADOW, 0

    ; Host state: this L1
    mov     rbx, cr0
    VMW     F_HOST_CR0, rbx
    mov     rbx, cr3
    VMW     F_HOST_CR3, rbx
    mov     rbx, cr4
    VMW     F_HOST_CR4, rbx
    VMW     F_HOST_CS_SEL, 0x08
    VMW     F_HOST_SS_SEL, 0x10
    VMW     F_HOST_DS_SEL, 0x10
    VMW     F_HOST_ES_SEL, 0x10
    VMW     F_HOST_TR_SEL, 0x18
    VMW     F_HOST_RSP, HOST_STACK
    lea     rbx, [l1_exit_handler]
    VMW     F_HOST_RIP, rbx

    ; L2: real mode at 0000:1000 (unrestricted guest)
    VMW     F_GUEST_CR0, 0x30       ; NE | ET
    VMW     F_GUEST_CR3, 0
    VMW     F_GUEST_CR4, 0x2000     ; VMXE (CR4_FIXED0), hidden by the mask
    VMW     F_GUEST_DR7, 0x400
    VMW     F_GUEST_RSP, 0xF00
    VMW     F_GUEST_RIP, 0x1000
    VMW     F_GUEST_RFLAGS, 0       ; bit 1 clear: invalid (fixed at exit 1)
    xor     ebx, ebx                ; segments ES..TR: base/selector 0
.seg:
    lea     edx, [F_GUEST_LIMIT + rbx * 2]
    mov     eax, 0xFFFF
    vmwrite rdx, rax
    jbe     fail
    lea     edx, [F_GUEST_AR + rbx * 2]
    mov     eax, 0x93               ; data, read/write, accessed
    cmp     ebx, 1
    jne     .notcs
    mov     eax, 0x9B               ; CS: code, read, accessed
.notcs:
    cmp     ebx, 6
    jne     .notldtr
    mov     eax, 0x10000            ; LDTR unusable
.notldtr:
    cmp     ebx, 7
    jne     .nottr
    mov     eax, 0x8B               ; TR: busy TSS
.nottr:
    vmwrite rdx, rax
    jbe     fail
    inc     ebx
    cmp     ebx, 8
    jb      .seg
    VMW     F_GDTR_LIMIT, 0xFFFF
    VMW     F_IDTR_LIMIT, 0xFFFF

    ; ---- VM-entry checks -------------------------------------------------
    STEP    24                      ; reserved pin control (bit 8)
    mov     rax, r12
    or      eax, 1 << 8
    VMW     F_PIN, rax
    vmlaunch
    EXPECT_FAIL_VALID 7
    VMW     F_PIN, r12
    STEP    25                      ; host CS selector 0
    VMW     F_HOST_CS_SEL, 0
    vmlaunch
    EXPECT_FAIL_VALID 8
    VMW     F_HOST_CS_SEL, 0x08
    STEP    26                      ; guest RFLAGS bit 1 clear: entry failure
    vmlaunch                        ; -> exit 1 at l1_exit_handler
    jmp     fail

launch_l2:
    STEP    27
    vmlaunch                        ; -> L2; exits come to l1_exit_handler
    jmp     fail

; ---------------------------------------------------------------------------
; VM exits from L2 (RSP = HOST_STACK, RAX = L2's RAX)
; ---------------------------------------------------------------------------
l1_exit_handler:
    mov     [abs RESULT + 16], rax
    mov     edx, F_EXIT_REASON      ; the last exit, for the report
    vmread  rax, rdx
    mov     [abs RESULT + 44], eax
    mov     edx, F_EXIT_QUAL
    vmread  rax, rdx
    mov     [abs RESULT + 48], eax
    mov     edx, F_GUEST_RIP
    vmread  rax, rdx
    mov     [abs RESULT + 52], eax
    inc     dword [abs RESULT + 8]
    mov     eax, [abs RESULT + 8]
    cmp     eax, 1
    je      exit_entry_failure
    cmp     eax, 2
    je      exit_cpuid
    cmp     eax, 3
    je      exit_hlt1
    cmp     eax, 4
    je      exit_ept_violation
    cmp     eax, 5
    je      exit_hlt2
    mov     eax, [abs RESULT + 40]  ; phase 2: the handler L1 armed
    cmp     eax, 1
    je      exit_msr_fail
    cmp     eax, 2
    je      exit_msr_hlt
    cmp     eax, 3
    je      exit_timer
    cmp     eax, 4
    je      exit_ad_hlt
    cmp     eax, 5
    je      exit_xo_hlt
    cmp     eax, 6
    je      exit_xo_read
    cmp     eax, 7
    je      exit_mmio_hlt
    cmp     eax, 8
    je      exit_misconfig
    cmp     eax, 9
    je      exit_l2_vmxon
    cmp     eax, 10
    je      exit_l2_vmread
    cmp     eax, 11
    je      exit_l2_pm_hlt
    cmp     eax, 12
    je      exit_shadow_vmread
    cmp     eax, 13
    je      exit_shadow_hlt
    cmp     eax, 14
    je      exit_tpr
    cmp     eax, 15
    je      exit_apic_access
    cmp     eax, 16
    je      exit_apic_hlt
    cmp     eax, 17
    je      exit_regv_write
    cmp     eax, 18
    je      exit_regv_hlt
    cmp     eax, 19
    je      exit_vid_eoi
    cmp     eax, 20
    je      exit_vid_hlt
    cmp     eax, 21
    je      exit_x2_eoi
    cmp     eax, 22
    je      exit_x2_hlt
    cmp     eax, 23
    je      exit_pi_eoi
    cmp     eax, 24
    je      exit_pi_hlt
    cmp     eax, 25
    je      exit_pi2_eoi
    cmp     eax, 26
    je      exit_pi2_hlt
    STEP    99                      ; unexpected exit
    jmp     fail

exit_entry_failure:
    STEP    30
    VMR     F_EXIT_REASON
    cmp     eax, 0x80000021
    jne     fail
    VMR     F_EXIT_QUAL
    cmp     dword [abs RESULT + 24], 0
    jne     .link_ptr
    STEP    34                      ; RFLAGS: qualification 0
    test    rax, rax
    jnz     fail
    VMW     F_GUEST_RFLAGS, 2
    mov     dword [abs RESULT + 24], 1
    dec     dword [abs RESULT + 8]  ; this exit is counted again below
    VMW     F_LINK_PTR, BAD_REGION  ; a VMCS of another revision
    vmlaunch                        ; -> entry failure, exit_entry_failure
    jmp     fail
.link_ptr:
    STEP    35                      ; invalid VMCS link pointer: qualification 4
    cmp     rax, 4
    jne     fail
    VMW     F_LINK_PTR, -1
    jmp     launch_l2

exit_cpuid:
    STEP    31
    VMR     F_EXIT_REASON
    cmp     eax, 10                 ; CPUID
    jne     fail
    STEP    32                      ; VMLAUNCH of a launched VMCS
    vmlaunch
    EXPECT_FAIL_VALID 4
    STEP    33
    VMR     F_EXIT_LEN
    mov     rbx, rax
    VMR     F_GUEST_RIP
    add     rax, rbx
    VMW     F_GUEST_RIP, rax
    vmresume
    jmp     fail

exit_hlt1:
    STEP    40
    VMR     F_EXIT_REASON
    cmp     eax, 12                 ; HLT
    jne     fail
    VMR     F_GUEST_RIP
    cmp     rax, 0x1008
    jne     fail
    STEP    41                      ; L2 wrote L2 GPA 0x2000 = L1 0x32000
    cmp     word [abs L2_BASE + 0x2000], 0x1111
    jne     fail
    STEP    42                      ; remap L2 0x2000 -> L1 0x33000
    mov     qword [abs EPT12_PT + 2 * 8], (L2_BASE + 0x3000) | EPT_RWX_WB
    mov     ecx, 1
    invept  rcx, [abs D_INVEPT]
    jbe     fail
    STEP    43                      ; INVEPT type 0 is not a type
    xor     ecx, ecx
    invept  rcx, [abs D_INVEPT]
    EXPECT_FAIL_VALID 28
    STEP    44
    mov     ecx, 1
    invvpid rcx, [abs D_INVVPID1]
    jbe     fail
    STEP    45                      ; single-context INVVPID of VPID 0
    mov     ecx, 1
    invvpid rcx, [abs D_INVVPID0]
    EXPECT_FAIL_VALID 28
    STEP    46
    VMR     F_EXIT_LEN
    mov     rbx, rax
    VMR     F_GUEST_RIP
    add     rax, rbx
    VMW     F_GUEST_RIP, rax
    vmresume
    jmp     fail

exit_ept_violation:
    STEP    50
    VMR     F_EXIT_REASON
    cmp     eax, 48
    jne     fail
    VMR     F_GUEST_PHYS
    cmp     rax, 0x5000
    jne     fail
    STEP    51                      ; a data read; EPT12 had no permissions
    VMR     F_EXIT_QUAL
    mov     rbx, rax
    and     ebx, 7
    cmp     ebx, 1
    jne     fail
    test    eax, 0x38
    jnz     fail
    STEP    52                      ; INVEPT took the old EPT02 mapping away
    cmp     word [abs L2_BASE + 0x3000], 0x2222
    jne     fail
    cmp     word [abs L2_BASE + 0x2000], 0x1111
    jne     fail
    STEP    53                      ; map L2 0x5000 -> L1 0x35000, retry
    mov     qword [abs EPT12_PT + 5 * 8], (L2_BASE + 0x5000) | EPT_RWX_WB
    vmresume
    jmp     fail

exit_hlt2:
    STEP    60
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    VMR     F_GUEST_RIP
    cmp     rax, 0x1012
    jne     fail
    STEP    61                      ; L2 read 0x5A5A through the new mapping
    cmp     word [abs RESULT + 16], 0x5A5A
    jne     fail
    mov     eax, [abs RESULT + 8]
    mov     [abs RESULT + 28], eax
    jmp     phase2

finish:
    STEP    62
    vmclear [abs P_VMCS]
    jbe     fail
    vmptrst [abs P_VMPTRST]
    jbe     fail
    cmp     qword [abs P_VMPTRST], -1
    jne     fail
    STEP    63
    vmxoff
    jbe     fail
    STEP    64                      ; not in VMX operation: #UD would follow
    mov     dword [abs RESULT], RESULT_MAGIC
    mov     eax, 1
    vmcall                          ; ordinary hypercall: test done
    hlt

; ---------------------------------------------------------------------------
; Phase 2 (L2 code entry points: L2_HLT, L2_SPIN, L2_AD, L2_XO_READ)
; ---------------------------------------------------------------------------
L2_HLT          equ 0x1000 + (l2_hlt - nvmx_test_l2_start)
L2_SPIN         equ 0x1000 + (l2_spin - nvmx_test_l2_start)
L2_AD           equ 0x1000 + (l2_ad - nvmx_test_l2_start)
L2_XO_READ      equ 0x1000 + (l2_xo_read - nvmx_test_l2_start)
L2_MMIO         equ 0x1000 + (l2_mmio - nvmx_test_l2_start)
L2_MISCONF      equ 0x1000 + (l2_misconf - nvmx_test_l2_start)
L2_VMX          equ 0x1000 + (l2_vmx - nvmx_test_l2_start)
L2_SHADOW       equ 0x1000 + (l2_shadow - nvmx_test_l2_start)
L2_APIC         equ 0x1000 + (l2_apic - nvmx_test_l2_start)
L2_REGV         equ 0x1000 + (l2_regv - nvmx_test_l2_start)
L2_X2           equ 0x1000 + (l2_x2 - nvmx_test_l2_start)
L2_PI           equ 0x1000 + (l2_pi - nvmx_test_l2_start)
L2_ISR51        equ 0x1000 + (l2_isr51 - nvmx_test_l2_start)
L2_ISR52        equ 0x1000 + (l2_isr52 - nvmx_test_l2_start)
L2_ISR53        equ 0x1000 + (l2_isr53 - nvmx_test_l2_start)
L2_ISR54        equ 0x1000 + (l2_isr54 - nvmx_test_l2_start)
L2_WAIT51       equ 0x1000 + (l2_wait51 - nvmx_test_l2_start)
L2_STI51        equ 0x1000 + (l2_sti51 - nvmx_test_l2_start)
L2_WAIT54       equ 0x1000 + (l2_wait54 - nvmx_test_l2_start)
L2_STI54        equ 0x1000 + (l2_sti54 - nvmx_test_l2_start)

%macro L2_SKIP 0                    ; L2 RIP += instruction length
    VMR     F_EXIT_LEN
    mov     rbx, rax
    VMR     F_GUEST_RIP
    add     rax, rbx
    VMW     F_GUEST_RIP, rax
%endmacro

%macro RESUME_AT 2                  ; handler id, L2 RIP
    mov     dword [abs RESULT + 40], %1
    VMW     F_GUEST_RIP, %2
    vmresume
    jmp     fail
%endmacro

phase2:
    ; ---- MSR areas ------------------------------------------------------
    STEP    70
    mov     qword [abs MSR_AREAS + 0x00], 0x174         ; entry load:
    mov     qword [abs MSR_AREAS + 0x08], 0x1234        ;   L2 SYSENTER_CS
    mov     dword [abs MSR_AREAS + 0x10], 0xC0000100    ;   FS base: refused
    mov     qword [abs MSR_AREAS + 0x40], 0x174         ; exit store
    mov     qword [abs MSR_AREAS + 0x80], 0x174         ; exit load:
    mov     qword [abs MSR_AREAS + 0x88], 0x5678        ;   L1 SYSENTER_CS
    VMW     F_ENTRY_LOAD_A, MSR_AREAS
    VMW     F_ENTRY_LOAD_N, 2
    VMW     F_EXIT_STORE_A, MSR_AREAS + 0x40
    VMW     F_EXIT_LOAD_A, MSR_AREAS + 0x80
    RESUME_AT 1, L2_HLT             ; -> entry failure at entry 2

exit_msr_fail:
    STEP    71
    VMR     F_EXIT_REASON
    cmp     eax, 0x80000022
    jne     fail
    VMR     F_EXIT_QUAL
    cmp     rax, 2
    jne     fail
    VMW     F_ENTRY_LOAD_N, 1
    VMW     F_EXIT_STORE_N, 1
    VMW     F_EXIT_LOAD_N, 1
    RESUME_AT 2, L2_HLT

exit_msr_hlt:
    STEP    72
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    STEP    73                      ; entry load reached L2, saved on exit
    VMR     F_GUEST_SYSCS
    cmp     rax, 0x1234
    jne     fail
    STEP    74                      ; exit store
    cmp     qword [abs MSR_AREAS + 0x48], 0x1234
    jne     fail
    STEP    75                      ; exit load into L1
    mov     ecx, 0x174
    rdmsr
    cmp     eax, 0x5678
    jne     fail
    VMW     F_ENTRY_LOAD_N, 0
    VMW     F_EXIT_STORE_N, 0
    VMW     F_EXIT_LOAD_N, 0
    or      dword [abs RESULT + 32], 1

    ; ---- VMX-preemption timer ---------------------------------------------
    STEP    76
    mov     ecx, 0x48D              ; TRUE_PINBASED: bit 6 may be 1?
    rdmsr
    bt      edx, 6
    jnc     .no_timer
    mov     ecx, 0x48F              ; TRUE_EXIT: save timer value may be 1?
    rdmsr
    bt      edx, 22
    jnc     .no_timer
    mov     rax, r12
    or      eax, 1 << 6
    VMW     F_PIN, rax
    VMR     F_EXIT_CTLS
    or      eax, 1 << 22
    VMW     F_EXIT_CTLS, rax
    VMW     F_TIMER, 2000
    RESUME_AT 3, L2_SPIN
.no_timer:
    or      dword [abs RESULT + 36], 2
    jmp     test_ad

exit_timer:
    STEP    77
    VMR     F_EXIT_REASON
    cmp     eax, 52
    jne     fail
    STEP    78                      ; saved: the timer ran out
    VMR     F_TIMER
    test    rax, rax
    jnz     fail
    VMR     F_GUEST_RIP
    cmp     rax, L2_SPIN
    jne     fail
    VMW     F_PIN, r12
    VMR     F_EXIT_CTLS
    and     eax, ~(1 << 22)
    VMW     F_EXIT_CTLS, rax
    or      dword [abs RESULT + 32], 2

    ; ---- EPT accessed and dirty flags -------------------------------------
test_ad:
    STEP    80
    mov     ecx, 0x48C              ; EPT_VPID_CAP bit 21
    rdmsr
    bt      eax, 21
    jnc     .no_ad
    VMW     F_EPTP, EPTP12 | (1 << 6)
    RESUME_AT 4, L2_AD
.no_ad:
    or      dword [abs RESULT + 36], 4
    jmp     test_xo

exit_ad_hlt:
    STEP    81
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    STEP    82                      ; accessed along the walk
    mov     rax, [abs EPT12_PML4]
    bt      rax, 8
    jnc     fail
    mov     rax, [abs EPT12_PD]
    bt      rax, 8
    jnc     fail
    STEP    83                      ; L2 0x2000 was read: A, not D
    mov     rax, [abs EPT12_PT + 2 * 8]
    and     eax, 0x300
    cmp     eax, 0x100
    jne     fail
    STEP    84                      ; L2 0x1000 was written: A and D
    mov     rax, [abs EPT12_PT + 1 * 8]
    and     eax, 0x300
    cmp     eax, 0x300
    jne     fail
    cmp     word [abs L2_BASE + 0x1800], 0x3333
    jne     fail
    VMW     F_EPTP, EPTP12
    or      dword [abs RESULT + 32], 4

    ; ---- EPT execute-only -------------------------------------------------
test_xo:
    STEP    86
    mov     ecx, 0x48C              ; EPT_VPID_CAP bit 0
    rdmsr
    bt      eax, 0
    jnc     .no_xo
    mov     byte [abs L2_BASE + 0x4000], 0xF4           ; HLT
    mov     qword [abs EPT12_PT + 4 * 8], (L2_BASE + 0x4000) | 0x34  ; X, WB
    RESUME_AT 5, 0x4000
.no_xo:
    or      dword [abs RESULT + 36], 8
    jmp     test_mmio

exit_xo_hlt:
    STEP    87                      ; L2 ran the HLT on the X-only page
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    VMR     F_GUEST_RIP
    cmp     rax, 0x4000
    jne     fail
    RESUME_AT 6, L2_XO_READ

exit_xo_read:
    STEP    88                      ; reading it: EPT violation, perms X
    VMR     F_EXIT_REASON
    cmp     eax, 48
    jne     fail
    VMR     F_GUEST_PHYS
    cmp     rax, 0x4000
    jne     fail
    VMR     F_EXIT_QUAL
    and     eax, 0x3F
    cmp     eax, 0x21               ; read; EPT12 entry X only
    jne     fail
    or      dword [abs RESULT + 32], 8

    ; ---- L0 MMIO behind L1's EPT12 mapping --------------------------------
test_mmio:
    STEP    90
    mov     qword [abs EPT12_PT + 7 * 8], 0xA00000 | 7  ; RWX, UC
    RESUME_AT 7, L2_MMIO

exit_mmio_hlt:
    STEP    91
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    STEP    92                      ; L2 read the device's ID register
    cmp     dword [abs L2_BASE + 0x1900], 0xCAFEBABE
    jne     fail
    or      dword [abs RESULT + 32], 16

    ; ---- EPT12 misconfiguration -------------------------------------------
    STEP    94
    mov     qword [abs EPT12_PT + 8 * 8], (L2_BASE + 0x5000) | 0x32 ; W, WB
    RESUME_AT 8, L2_MISCONF

exit_misconfig:
    STEP    95
    VMR     F_EXIT_REASON
    cmp     eax, 49
    jne     fail
    VMR     F_GUEST_PHYS
    cmp     rax, 0x8000
    jne     fail
    or      dword [abs RESULT + 32], 32

    ; ---- VMX instructions in L2 -------------------------------------------
    ; Real mode makes them #UD before they could exit: L2 goes to flat
    ; 32-bit protected mode (no paging) first.
    STEP    100
    VMW     F_GUEST_CR0, 0x31       ; PE | NE | ET
    VMW     F_GUEST_AR + 0 * 2, 0xC093
    VMW     F_GUEST_AR + 1 * 2, 0xC09B
    VMW     F_GUEST_AR + 2 * 2, 0xC093
    VMW     F_GUEST_AR + 3 * 2, 0xC093
    VMW     F_GUEST_LIMIT + 0 * 2, 0xFFFFFFFF
    VMW     F_GUEST_LIMIT + 1 * 2, 0xFFFFFFFF
    VMW     F_GUEST_LIMIT + 2 * 2, 0xFFFFFFFF
    VMW     F_GUEST_LIMIT + 3 * 2, 0xFFFFFFFF
    RESUME_AT 9, L2_VMX

exit_l2_vmxon:
    STEP    101
    VMR     F_EXIT_REASON
    cmp     eax, 27                 ; VMXON
    jne     fail
    STEP    102                     ; qualification: the displacement
    VMR     F_EXIT_QUAL
    cmp     rax, 0x3000
    jne     fail
    VMR     F_EXIT_LEN
    cmp     eax, 8
    jne     fail
    VMR     F_GUEST_RIP
    cmp     rax, L2_VMX
    jne     fail
    L2_SKIP
    mov     dword [abs RESULT + 40], 10
    vmresume
    jmp     fail

exit_l2_vmread:
    STEP    103
    VMR     F_EXIT_REASON
    cmp     eax, 23                 ; VMREAD
    jne     fail
    STEP    104                     ; register operand, EAX <- field in ECX
    VMR     F_EXIT_INFO
    bt      eax, 10
    jnc     fail
    mov     ebx, eax
    shr     ebx, 3
    and     ebx, 0xF
    jnz     fail
    shr     eax, 28
    cmp     eax, 1
    jne     fail
    L2_SKIP
    mov     dword [abs RESULT + 40], 11
    vmresume
    jmp     fail

exit_l2_pm_hlt:
    STEP    105
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    or      dword [abs RESULT + 32], 64

    ; ---- VMCS shadowing ---------------------------------------------------
    STEP    110
    mov     ecx, 0x48B              ; PROCBASED_CTLS2: bit 14 may be 1?
    rdmsr
    bt      edx, 14
    jc      .shadow
    or      dword [abs RESULT + 36], 128
    jmp     test_apic
.shadow:
    mov     dword [abs SHADOW_VMCS], NVMX_REVISION | 0x80000000
    mov     qword [abs P_SHADOW], SHADOW_VMCS
    vmptrld [abs P_SHADOW]
    jbe     fail
    STEP    111                     ; VMLAUNCH of a shadow VMCS: VMfailInvalid
    vmlaunch
    jnc     fail
    VMW     0x681E, 0xABCD          ; the shadow's guest RIP
    STEP    112
    vmptrld [abs P_VMCS]
    jbe     fail
    or      byte [abs VMREAD_BM + (0x4400 >> 3)], 1     ; VM-instruction error
    VMW     F_VMREAD_BM, VMREAD_BM
    VMW     F_VMWRITE_BM, VMWRITE_BM
    VMW     F_LINK_PTR, SHADOW_VMCS
    VMR     F_PROC2
    or      eax, 1 << 14
    VMW     F_PROC2, rax
    RESUME_AT 12, L2_SHADOW

exit_shadow_vmread:
    STEP    113                     ; only the VMREAD of 0x4400 exits
    VMR     F_EXIT_REASON
    cmp     eax, 23
    jne     fail
    STEP    114                     ; L2 read the shadow's 0xABCD: VMsucceed
    cmp     dword [abs L2_BASE + 0x1A00], 0xABCD
    jne     fail
    cmp     word [abs L2_BASE + 0x1A04], 0
    jne     fail
    STEP    115                     ; L2's VMWRITE reached the shadow VMCS
    vmptrld [abs P_SHADOW]
    jbe     fail
    VMR     0x6820
    cmp     rax, 0x55
    jne     fail
    vmptrld [abs P_VMCS]
    jbe     fail
    L2_SKIP
    mov     dword [abs RESULT + 40], 13
    vmresume
    jmp     fail

exit_shadow_hlt:
    STEP    116
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    or      dword [abs RESULT + 32], 128

    ; ---- TPR shadow and APIC-access virtualization ------------------------
test_apic:
    STEP    120
    mov     ecx, 0x48E              ; TRUE_PROCBASED: bit 21 may be 1?
    rdmsr
    bt      edx, 21
    jnc     .no_apic
    mov     ecx, 0x48B              ; PROCBASED_CTLS2: bit 0 may be 1?
    rdmsr
    bt      edx, 0
    jc      .apic
.no_apic:
    or      dword [abs RESULT + 36], 256 | 512 | 1024 | 2048 | 4096 | 8192
    jmp     finish
.apic:
    mov     byte [abs VAPIC_PAGE + 0x80], 0x50          ; VTPR 5 >= threshold
    mov     qword [abs EPT12_PT + 10 * 8], APIC_ACCESS | EPT_RWX_WB
    VMW     F_VAPIC, VAPIC_PAGE
    VMW     F_APIC_ACCESS, APIC_ACCESS
    VMW     F_TPR_THRESHOLD, 3
    VMR     F_PROC
    or      eax, 1 << 21
    VMW     F_PROC, rax
    VMR     F_PROC2
    or      eax, 1
    VMW     F_PROC2, rax
    RESUME_AT 14, L2_APIC

exit_tpr:
    STEP    121                     ; VTPR 1 < threshold 3: trap-like exit
    VMR     F_EXIT_REASON
    cmp     eax, 43
    jne     fail
    STEP    122                     ; the write went to the virtual-APIC page
    cmp     dword [abs VAPIC_PAGE + 0x80], 0x10
    jne     fail
    VMR     F_GUEST_RIP
    cmp     rax, L2_APIC + 10       ; after the MOV
    jne     fail
    VMW     F_TPR_THRESHOLD, 0      ; else VM entry exits again at once
    mov     dword [abs RESULT + 40], 15
    vmresume
    jmp     fail

exit_apic_access:
    STEP    123
    VMR     F_EXIT_REASON
    cmp     eax, 44
    jne     fail
    STEP    124                     ; offset 0x30, linear read
    VMR     F_EXIT_QUAL
    and     eax, 0xFFFF
    cmp     eax, 0x30
    jne     fail
    L2_SKIP
    mov     dword [abs RESULT + 40], 16
    vmresume
    jmp     fail

exit_apic_hlt:
    STEP    125
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    or      dword [abs RESULT + 32], 256

    ; ---- APIC-register virtualization ------------------------------------
test_regv:
    STEP    130
    mov     ecx, 0x48B              ; PROCBASED_CTLS2: bit 8 may be 1?
    rdmsr
    bt      edx, 8
    jc      .regv
    or      dword [abs RESULT + 36], 512
    jmp     test_vid
.regv:
    mov     dword [abs VAPIC_PAGE + 0x20], 0x0A000000   ; virtual APIC ID
    VMR     F_PROC2
    or      eax, 1 << 8
    VMW     F_PROC2, rax
    RESUME_AT 17, L2_REGV

exit_regv_write:
    STEP    131                     ; the divide configuration write
    VMR     F_EXIT_REASON
    cmp     eax, 56
    jne     fail
    VMR     F_EXIT_QUAL
    and     eax, 0xFFF
    cmp     eax, 0x3E0
    jne     fail
    STEP    132                     ; in the page; trap-like (after the MOV)
    cmp     dword [abs VAPIC_PAGE + 0x3E0], 0xB
    jne     fail
    VMR     F_GUEST_RIP
    cmp     rax, L2_REGV + 20
    jne     fail
    STEP    133                     ; the read of the ID did not exit
    cmp     dword [abs L2_BASE + 0x1B00], 0x0A000000
    jne     fail
    mov     dword [abs RESULT + 40], 18
    vmresume
    jmp     fail

exit_regv_hlt:
    STEP    134
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    or      dword [abs RESULT + 32], 512

    ; ---- Virtual-interrupt delivery --------------------------------------
    ; L2 back to real mode: its interrupts go through the IVT at L2 0.
test_vid:
    STEP    135
    VMW     F_GUEST_CR0, 0x30
    VMW     F_GUEST_AR + 0 * 2, 0x93
    VMW     F_GUEST_AR + 1 * 2, 0x9B
    VMW     F_GUEST_AR + 2 * 2, 0x93
    VMW     F_GUEST_AR + 3 * 2, 0x93
    VMW     F_GUEST_LIMIT + 0 * 2, 0xFFFF
    VMW     F_GUEST_LIMIT + 1 * 2, 0xFFFF
    VMW     F_GUEST_LIMIT + 2 * 2, 0xFFFF
    VMW     F_GUEST_LIMIT + 3 * 2, 0xFFFF
    xor     ebx, ebx                ; ES CS SS DS: selector 0, base 0
.rmseg:
    lea     edx, [F_GUEST_ES_SEL + rbx * 2]
    xor     eax, eax
    vmwrite rdx, rax
    jbe     fail
    lea     edx, [F_GUEST_ES_BASE + rbx * 2]
    vmwrite rdx, rax
    jbe     fail
    inc     ebx
    cmp     ebx, 4
    jb      .rmseg
    VMW     F_IDTR_BASE, 0          ; the IVT at L2 0
    VMW     F_IDTR_LIMIT, 0x3FF
    mov     dword [abs L2_BASE + 0x51 * 4], L2_ISR51    ; 0000:offset
    mov     dword [abs L2_BASE + 0x52 * 4], L2_ISR52
    mov     dword [abs L2_BASE + 0x53 * 4], L2_ISR53
    mov     dword [abs L2_BASE + 0x54 * 4], L2_ISR54
    mov     ecx, 0x48B              ; PROCBASED_CTLS2: bit 9 may be 1?
    rdmsr
    bt      edx, 9
    jc      .vid
    ; x2APIC (bit 11) and posted interrupts (12, 13) take their
    ; interrupts by virtual-interrupt delivery too.
    or      dword [abs RESULT + 36], 1024 | 2048 | 4096 | 8192
    jmp     finish
.vid:
    mov     byte [abs VAPIC_PAGE + 0x80], 0x10          ; VTPR 1
    or      dword [abs VAPIC_PAGE + 0x220], 1 << (0x51 - 64)    ; VIRR
    VMW     F_INTR_STATUS, 0x51                         ; RVI
    VMW     F_EOI_EXIT1, 1 << (0x51 - 64)
    VMR     F_PROC2
    or      eax, (1 << 8) | (1 << 9)
    VMW     F_PROC2, rax
    VMW     F_GUEST_RFLAGS, 0x2         ; IF=0: delivered after L2's STI
    RESUME_AT 19, L2_STI51

exit_vid_eoi:
    STEP    136                     ; L2's EOI: EOI-induced exit, vector
    VMR     F_EXIT_REASON
    cmp     eax, 45
    jne     fail
    VMR     F_EXIT_QUAL
    cmp     rax, 0x51
    jne     fail
    STEP    137                     ; L2 ran the handler; VISR, VIRR, RVI, SVI 0
    cmp     word [abs L2_BASE + 0x1B10], 0x5151
    jne     fail
    cmp     dword [abs VAPIC_PAGE + 0x120], 0
    jne     fail
    cmp     dword [abs VAPIC_PAGE + 0x220], 0
    jne     fail
    VMR     F_INTR_STATUS
    test    eax, eax
    jnz     fail
    mov     dword [abs RESULT + 40], 20
    vmresume
    jmp     fail

exit_vid_hlt:
    STEP    138
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    or      dword [abs RESULT + 32], 1024

    ; ---- Virtualize x2APIC mode ------------------------------------------
test_x2apic:
    STEP    140
    mov     ecx, 0x48B              ; PROCBASED_CTLS2: bit 4 may be 1?
    rdmsr
    bt      edx, 4
    jc      .x2
    or      dword [abs RESULT + 36], 2048 | 4096 | 8192
    jmp     finish
.x2:
    VMW     F_MSR_BM, MSR_BITMAP
    VMR     F_PROC
    or      eax, 1 << 28            ; use MSR bitmaps (all 0: no exits)
    VMW     F_PROC, rax
    VMR     F_PROC2                 ; x2APIC mode, no APIC-access page
    and     eax, ~1
    or      eax, 1 << 4
    VMW     F_PROC2, rax
    mov     byte [abs VAPIC_PAGE + 0x80], 0x20          ; VTPR 2
    VMW     F_EOI_EXIT1, 1 << (0x52 - 64)
    VMW     F_GUEST_RFLAGS, 0x202
    RESUME_AT 21, L2_X2

exit_x2_eoi:
    STEP    141                     ; WRMSR 80BH: EOI-induced exit
    VMR     F_EXIT_REASON
    cmp     eax, 45
    jne     fail
    VMR     F_EXIT_QUAL
    cmp     rax, 0x52
    jne     fail
    STEP    142                     ; RDMSR 808H and 802H from the page
    cmp     dword [abs L2_BASE + 0x1B20], 0x20
    jne     fail
    cmp     dword [abs L2_BASE + 0x1B24], 0x0A000000
    jne     fail
    STEP    143                     ; WRMSR 808H wrote VTPR
    cmp     dword [abs VAPIC_PAGE + 0x80], 0x30
    jne     fail
    STEP    144                     ; the self-IPI was delivered, and EOIed
    cmp     word [abs L2_BASE + 0x1B28], 0x5252
    jne     fail
    cmp     dword [abs VAPIC_PAGE + 0x120], 0
    jne     fail
    cmp     dword [abs VAPIC_PAGE + 0x220], 0
    jne     fail
    mov     dword [abs RESULT + 40], 22
    vmresume
    jmp     fail

exit_x2_hlt:
    STEP    145
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    or      dword [abs RESULT + 32], 2048

    ; ---- Posted interrupts -----------------------------------------------
test_posted:
    STEP    146
    mov     ecx, 0x48D              ; TRUE_PINBASED: bit 7 may be 1?
    rdmsr
    bt      edx, 7
    jc      .pi
    or      dword [abs RESULT + 36], 4096 | 8192
    jmp     finish
.pi:
    or      dword [abs PID + 8], 1 << (0x53 - 64)       ; PIR
    or      byte [abs PID + 32], 1                      ; ON
    VMW     F_PI_NV, PI_NV
    VMW     F_PI_DESC, PID
    mov     rax, r12
    or      eax, 1 << 7
    VMW     F_PIN, rax
    VMR     F_EXIT_CTLS
    or      eax, 1 << 15            ; acknowledge interrupt on exit
    VMW     F_EXIT_CTLS, rax
    VMW     F_EOI_EXIT1, 1 << (0x53 - 64)
    VMW     F_GUEST_RFLAGS, 0x202
    RESUME_AT 23, L2_PI

exit_pi_eoi:
    STEP    147
    VMR     F_EXIT_REASON
    cmp     eax, 45
    jne     fail
    VMR     F_EXIT_QUAL
    cmp     rax, 0x53
    jne     fail
    STEP    148                     ; delivered; the descriptor processed
    cmp     word [abs L2_BASE + 0x1B30], 0x5353
    jne     fail
    test    byte [abs PID + 32], 1
    jnz     fail
    cmp     dword [abs PID + 8], 0
    jne     fail
    mov     dword [abs RESULT + 40], 24
    vmresume
    jmp     fail

exit_pi_hlt:
    STEP    149
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    or      dword [abs RESULT + 32], 4096

    ; ---- Posted interrupt from another vCPU ------------------------------
    STEP    151
    hlt                             ; L0 runs nvmx_pi_send on a second vCPU
    STEP    152                     ; it posted 0x54 and sent PI_NV (pending)
    test    byte [abs PID + 32], 1
    jz      fail
    VMW     F_EOI_EXIT1, 1 << (0x54 - 64)
    VMW     F_GUEST_RFLAGS, 0x2     ; IF=0: delivered after L2's STI
    RESUME_AT 25, L2_STI54          ; the notification arrives in L2

exit_pi2_eoi:
    STEP    153
    VMR     F_EXIT_REASON
    cmp     eax, 45
    jne     fail
    VMR     F_EXIT_QUAL
    cmp     rax, 0x54
    jne     fail
    STEP    154
    cmp     word [abs L2_BASE + 0x1B34], 0x5454
    jne     fail
    test    byte [abs PID + 32], 1
    jnz     fail
    cmp     dword [abs PID + 8], 0
    jne     fail
    mov     dword [abs RESULT + 40], 26
    vmresume
    jmp     fail

exit_pi2_hlt:
    STEP    155
    VMR     F_EXIT_REASON
    cmp     eax, 12
    jne     fail
    or      dword [abs RESULT + 32], 8192
    jmp     finish

fail:
    hlt
    jmp     fail

; Real-mode L2: wait (a bounded loop) until the interrupt handler stored
; %2 at %1, then HLT. The interrupt may come at VM entry or a few
; instructions later.
; Before L2 takes a virtual interrupt: write its stack page (page 0, also
; the IVT) so that page is in EPT02 when the delivery pushes. Bochs records
; a stale event, not the interrupt, in the IDT-vectoring information of an
; EPT violation taken during virtual-interrupt delivery; real VT-x records
; the interrupt, and L0 delivers it again after the EPT02 fill.
%macro L2_TOUCH0 0
    db 0x50                                 ; push ax
    db 0x58                                 ; pop ax
%endmacro

%macro L2_WAIT 2
    db 0xB9, 0xFF, 0xFF                     ; mov cx, 0xFFFF
    db 0x81, 0x3E, (%1) & 0xFF, (%1) >> 8   ; cmp word [%1], %2
    db (%2) & 0xFF, (%2) >> 8
    db 0x74, 0x02                           ; je .done
    db 0xE2, 0xF6                           ; loop .cmp
    db 0xF4                                 ; .done: hlt
%endmacro

; L2 (16-bit real mode), copied to L2 GPA 0x1000
nvmx_test_l2_start:
    db 0x0F, 0xA2                           ; 1000 cpuid
    db 0xC7, 0x06, 0x00, 0x20, 0x11, 0x11   ; 1002 mov word [0x2000], 0x1111
    db 0xF4                                 ; 1008 hlt
    db 0xC7, 0x06, 0x00, 0x20, 0x22, 0x22   ; 1009 mov word [0x2000], 0x2222
    db 0xA1, 0x00, 0x50                     ; 100F mov ax, [0x5000]
    db 0xF4                                 ; 1012 hlt
l2_hlt:
    db 0xF4                                 ; hlt
l2_spin:
    db 0xEB, 0xFE                           ; jmp $
l2_ad:
    db 0xA1, 0x00, 0x20                     ; mov ax, [0x2000]
    db 0xC7, 0x06, 0x00, 0x18, 0x33, 0x33   ; mov word [0x1800], 0x3333
    db 0xF4                                 ; hlt
l2_xo_read:
    db 0xA1, 0x00, 0x40                     ; mov ax, [0x4000]
    db 0xF4                                 ; hlt
l2_mmio:
    db 0x67, 0x66, 0xA1, 0x00, 0x70, 0x00, 0x00         ; mov eax, [0x7000]
    db 0x66, 0xA3, 0x00, 0x19                           ; mov [0x1900], eax
    db 0x67, 0x66, 0xC7, 0x05, 0x04, 0x70, 0x00, 0x00   ; mov dword [0x7004],
    db 0x78, 0x56, 0x34, 0x12                           ;   0x12345678
    db 0xF4                                             ; hlt
l2_misconf:
    db 0xA1, 0x00, 0x80                     ; mov ax, [0x8000]
    db 0xF4                                 ; hlt
l2_vmx:                                     ; 32-bit protected mode
    db 0xF3, 0x0F, 0xC7, 0x35, 0x00, 0x30, 0x00, 0x00   ; vmxon [0x3000]
    db 0x0F, 0x78, 0xC8                     ; vmread eax, ecx
    db 0xF4                                 ; hlt
l2_shadow:                                  ; 32-bit protected mode
    db 0xB9, 0x1E, 0x68, 0x00, 0x00         ; mov ecx, 0x681E (guest RIP)
    db 0x0F, 0x78, 0xC8                     ; vmread eax, ecx (shadowed)
    db 0x0F, 0x96, 0xC3                     ; setbe bl
    db 0xA3, 0x00, 0x1A, 0x00, 0x00         ; mov [0x1A00], eax
    db 0xB9, 0x20, 0x68, 0x00, 0x00         ; mov ecx, 0x6820 (guest RFLAGS)
    db 0xB8, 0x55, 0x00, 0x00, 0x00         ; mov eax, 0x55
    db 0x0F, 0x79, 0xC8                     ; vmwrite ecx, eax (shadowed)
    db 0x0F, 0x96, 0xC7                     ; setbe bh
    db 0x89, 0x1D, 0x04, 0x1A, 0x00, 0x00   ; mov [0x1A04], ebx
    db 0xB9, 0x00, 0x44, 0x00, 0x00         ; mov ecx, 0x4400
    db 0x0F, 0x78, 0xC8                     ; vmread eax, ecx (bitmap: exit)
    db 0xF4                                 ; hlt
l2_apic:                                    ; 32-bit protected mode
    db 0xC7, 0x05, 0x80, 0xA0, 0x00, 0x00   ; mov dword [0xA080], 0x10
    db 0x10, 0x00, 0x00, 0x00               ;   (TPR)
    db 0xA1, 0x30, 0xA0, 0x00, 0x00         ; mov eax, [0xA030]
    db 0xF4                                 ; hlt
l2_regv:                                    ; 32-bit protected mode
    db 0xA1, 0x20, 0xA0, 0x00, 0x00         ; mov eax, [0xA020] (APIC ID)
    db 0xA3, 0x00, 0x1B, 0x00, 0x00         ; mov [0x1B00], eax
    db 0xC7, 0x05, 0xE0, 0xA3, 0x00, 0x00   ; mov dword [0xA3E0], 0xB
    db 0x0B, 0x00, 0x00, 0x00               ;   (divide configuration)
    db 0xF4                                 ; hlt
; Real mode from here on
l2_x2:
    L2_TOUCH0
    db 0x66, 0xB9, 0x08, 0x08, 0x00, 0x00   ; mov ecx, 0x808 (TPR)
    db 0x0F, 0x32                           ; rdmsr
    db 0x66, 0xA3, 0x20, 0x1B               ; mov [0x1B20], eax
    db 0x66, 0xB9, 0x02, 0x08, 0x00, 0x00   ; mov ecx, 0x802 (APIC ID)
    db 0x0F, 0x32                           ; rdmsr
    db 0x66, 0xA3, 0x24, 0x1B               ; mov [0x1B24], eax
    db 0x66, 0xB9, 0x08, 0x08, 0x00, 0x00   ; mov ecx, 0x808
    db 0x66, 0xB8, 0x30, 0x00, 0x00, 0x00   ; mov eax, 0x30
    db 0x66, 0x31, 0xD2                     ; xor edx, edx
    db 0x0F, 0x30                           ; wrmsr (TPR 0x30)
    db 0x66, 0xB9, 0x3F, 0x08, 0x00, 0x00   ; mov ecx, 0x83F (SELF IPI)
    db 0x66, 0xB8, 0x52, 0x00, 0x00, 0x00   ; mov eax, 0x52
    db 0x0F, 0x30                           ; wrmsr
    L2_WAIT 0x1B28, 0x5252
l2_pi:
    L2_TOUCH0
    db 0xBA, 0xF0, 0x05                     ; mov dx, IPI_PORT
    db 0xB8, PI_NV, 0x00                    ; mov ax, PI_NV (to this vCPU)
    db 0xEF                                 ; out dx, ax
    L2_WAIT 0x1B30, 0x5353
l2_sti51:
    L2_TOUCH0
    db 0xFB                                 ; sti
l2_wait51:
    L2_WAIT 0x1B10, 0x5151
l2_sti54:
    L2_TOUCH0
    db 0xFB                                 ; sti
l2_wait54:
    L2_WAIT 0x1B34, 0x5454
l2_isr51:                                   ; EOI through the APIC-access page
    db 0xC7, 0x06, 0x10, 0x1B, 0x51, 0x51   ; mov word [0x1B10], 0x5151
    db 0x66, 0xC7, 0x06, 0xB0, 0xA0         ; mov dword [0xA0B0], 0
    db 0x00, 0x00, 0x00, 0x00
    db 0xCF                                 ; iret
l2_isr52:                                   ; EOI by WRMSR 80BH
    db 0xC7, 0x06, 0x28, 0x1B, 0x52, 0x52   ; mov word [0x1B28], 0x5252
    db 0xEB, l2_eoi - l2_isr53              ; jmp l2_eoi
l2_isr53:
    db 0xC7, 0x06, 0x30, 0x1B, 0x53, 0x53   ; mov word [0x1B30], 0x5353
    db 0xEB, l2_eoi - l2_isr54              ; jmp l2_eoi
l2_isr54:
    db 0xC7, 0x06, 0x34, 0x1B, 0x54, 0x54   ; mov word [0x1B34], 0x5454
l2_eoi:
    db 0x66, 0xB9, 0x0B, 0x08, 0x00, 0x00   ; mov ecx, 0x80B (EOI)
    db 0x66, 0x31, 0xC0                     ; xor eax, eax
    db 0x66, 0x31, 0xD2                     ; xor edx, edx
    db 0x0F, 0x30                           ; wrmsr
    db 0xCF                                 ; iret
nvmx_test_l2_end:

nvmx_test_l1_end:

%if nvmx_test_l1_end - nvmx_test_l1_start > L1_CODE_MAX
%error "L1 code too large"
%endif

; ===========================================================================
; VMX Test 28's second vCPU of the Test 13 L1 (not in VMX operation),
; copied to L1 0x40000: posts vector 0x54 in the descriptor, sends L1's
; notification vector to vCPU 1 (the Test 13 vCPU) and ends.
; ===========================================================================
global nvmx_pi_send_start
global nvmx_pi_send_end
nvmx_pi_send_start:
    lock or dword [abs PID + 8], 1 << (0x54 - 64)       ; PIR
    lock or byte [abs PID + 32], 1                      ; ON
    mov     dx, IPI_PORT
    mov     ax, (1 << 8) | PI_NV
    out     dx, ax
    mov     eax, 1
    vmcall
nvmx_pi_send_end:

; ===========================================================================
; VMX Test 23: two vCPUs of one L1 (one VM, one EPT01) and one VMCS12.
; Copied to L1 0x48000. L0 runs vCPU A from SMP_A to its HLT, then vCPU B
; from SMP_B to its HLT, then A and B again from after their HLTs:
;   A: VMXON, VMCLEAR + VMPTRLD V, VMWRITE guest RIP 0x1111, HLT
;   B: VMXON, VMPTRLD V (current on A): VMREAD sees 0x1111; VMWRITE
;      0x2222; VMCLEAR V; VMPTRST gives -1; HLT
;   A: VMREAD of its current V sees B's 0x2222; VMXOFF, VMCALL 1
;   B: VMXOFF, VMCALL 1
; A failure stores its step at SMP_DATA + 0x2C (0 = none).
; ===========================================================================
SMP_BASE        equ 0x48000
SMP_VMXON_A     equ 0x4A000
SMP_VMXON_B     equ 0x4B000
SMP_VMCS        equ 0x4C000
SMP_DATA        equ 0x4D000         ; +0 +8 +0x10 pointers, +0x28 B read,
                                    ; +0x2C failed step, +0x30 A read,
                                    ; +0x38 VMPTRST
%macro SSTEP 1
    mov     dword [abs SMP_DATA + 0x20], %1
%endmacro

nvmx_smp_start:
smp_a:
    SSTEP   1
    mov     rax, cr4
    or      eax, 0x2000
    mov     cr4, rax
    mov     dword [abs SMP_VMXON_A], NVMX_REVISION
    mov     dword [abs SMP_VMCS], NVMX_REVISION
    mov     qword [abs SMP_DATA + 0x00], SMP_VMXON_A
    mov     qword [abs SMP_DATA + 0x08], SMP_VMXON_B
    mov     qword [abs SMP_DATA + 0x10], SMP_VMCS
    vmxon   [abs SMP_DATA + 0x00]
    jbe     smp_fail
    SSTEP   2
    vmclear [abs SMP_DATA + 0x10]
    jbe     smp_fail
    vmptrld [abs SMP_DATA + 0x10]
    jbe     smp_fail
    mov     edx, 0x681E
    mov     eax, 0x1111
    vmwrite rdx, rax
    jbe     smp_fail
    hlt                             ; -> vCPU B
    SSTEP   3                       ; B's VMWRITE, through the shared cache
    mov     edx, 0x681E
    vmread  rax, rdx
    jbe     smp_fail
    mov     [abs SMP_DATA + 0x30], rax
    cmp     rax, 0x2222
    jne     smp_fail
    vmxoff
    mov     eax, 1
    vmcall

nvmx_smp_b:
    SSTEP   11
    mov     rax, cr4
    or      eax, 0x2000
    mov     cr4, rax
    mov     dword [abs SMP_VMXON_B], NVMX_REVISION
    vmxon   [abs SMP_DATA + 0x08]
    jbe     smp_fail
    SSTEP   12                      ; V is current on A
    vmptrld [abs SMP_DATA + 0x10]
    jbe     smp_fail
    mov     edx, 0x681E
    vmread  rax, rdx
    jbe     smp_fail
    mov     [abs SMP_DATA + 0x28], rax
    cmp     rax, 0x1111
    jne     smp_fail
    SSTEP   13
    mov     eax, 0x2222
    vmwrite rdx, rax
    jbe     smp_fail
    vmclear [abs SMP_DATA + 0x10]
    jbe     smp_fail
    SSTEP   14                      ; no current VMCS on B
    vmptrst [abs SMP_DATA + 0x38]
    jbe     smp_fail
    cmp     qword [abs SMP_DATA + 0x38], -1
    jne     smp_fail
    hlt                             ; -> vCPU A
    vmxoff
    mov     eax, 1
    vmcall

smp_fail:
    mov     eax, [abs SMP_DATA + 0x20]
    mov     [abs SMP_DATA + 0x2C], eax
.stop:
    hlt
    jmp     .stop
nvmx_smp_end:

section .note.GNU-stack noalloc noexec nowrite progbits
