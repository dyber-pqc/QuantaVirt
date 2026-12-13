/* ===========================================================================
 * QuantaVirt Hypervisor - Nested Intel VMX
 * File: boot/include/boot/vmx_nested.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Lets a guest hypervisor (L1) run its own guests (L2) on the Intel VMX path
 * the hypervisor boots (boot/common/vmx_guest_test.c). Two parts:
 *
 *   boot/common/vmx_nested_core.c  architectural logic with no hardware or
 *       memory access of its own: the VMCS12 layout and VMREAD/VMWRITE, the
 *       capability MSRs reported to L1, the VM-entry checks, the VMCS01 +
 *       VMCS12 -> VMCS02 control merge, the L2-exit routing decision, the
 *       L1 host-state load and the EPT12 x EPT01 composition. Host unit
 *       tests compile it directly (tests/unit/test_vmx_nested.c).
 *
 *   boot/common/vmx_nested.c  the glue: decodes L1's VMX instructions and
 *       their memory operands, builds and enters VMCS02, reflects L2 exits
 *       to L1 and keeps the shadow EPT (EPT02).
 *
 * Off by default: a vCPU gets nested VMX only through nvmx_enable(), and
 * only then sees CPUID.1:ECX.VMX, IA32_FEATURE_CONTROL with VMX enabled and
 * the VMX capability MSRs. See docs/architecture/virtualization.md.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_VMX_NESTED_H
#define QUANTAVIRT_BOOT_VMX_NESTED_H

#include <stdint.h>
#include <stdbool.h>
#include <boot/vmx.h>

/* ===========================================================================
 * VMCS12: the layout of a VMCS region owned by L1
 * ===========================================================================
 * The format of a VMCS region is implementation specific, so L1 sees this
 * one: the revision identifier, the abort indicator, the launch state, then
 * one 64-bit slot per supported field, in the order of the sorted field
 * table in vmx_nested_core.c. The hypervisor keeps a copy of the current
 * VMCS12 and writes it back on VMCLEAR, on VMPTRLD of another VMCS and on
 * VMXOFF, as a processor may cache the current VMCS.
 */

#define NVMX_VMCS12_REVISION    0x4E565831u     /* "NVX1"; bit 31 clear */
#define NVMX_LAUNCH_CLEAR       0u
#define NVMX_LAUNCH_LAUNCHED    1u
#define NVMX_MAX_FIELDS         200

typedef struct {
    uint32_t revision_id;       /* bits 30:0 revision, bit 31 shadow VMCS */
    uint32_t abort;             /* VMX-abort indicator */
    uint32_t launch_state;      /* NVMX_LAUNCH_* */
    uint32_t reserved;
    uint64_t field[NVMX_MAX_FIELDS];
} nvmx_vmcs12_t;

_Static_assert(sizeof(nvmx_vmcs12_t) <= 4096, "VMCS12 must fit in a VMCS region");

#define NVMX_VMCS12_LAUNCH_OFFSET   8   /* offset of launch_state */

/* Field widths, from encoding bits 14:13 */
#define NVMX_WIDTH_16       0
#define NVMX_WIDTH_64       1
#define NVMX_WIDTH_32       2
#define NVMX_WIDTH_NATURAL  3

/* Field types, from encoding bits 11:10 */
#define NVMX_TYPE_CONTROL   0
#define NVMX_TYPE_EXIT_INFO 1   /* read-only */
#define NVMX_TYPE_GUEST     2
#define NVMX_TYPE_HOST      3

/* Number of supported fields, and the field at a table index. */
unsigned nvmx_field_count(void);
uint32_t nvmx_field_at(unsigned index);

/* Table index of a supported field encoding, or -1 when the encoding is not
 * a supported field (unknown field, reserved bits set, or the "high" access
 * of a field that is not 64 bits wide). */
int nvmx_field_index(uint64_t encoding);

/* VMREAD / VMWRITE semantics on a VMCS12 image. Return 0, or the
 * VM-instruction error number for VMfailValid: 12 (unsupported field) or
 * 13 (VMWRITE to a read-only field). The value of a 16- or 32-bit field is
 * truncated on write; a "high" access reads or writes bits 63:32. */
int nvmx_vmread(const nvmx_vmcs12_t *v, uint64_t encoding, uint64_t *value);
int nvmx_vmwrite(nvmx_vmcs12_t *v, uint64_t encoding, uint64_t value);

/* Hypervisor-internal access, read-only fields included. An unsupported
 * encoding reads as 0 and is not written. */
uint64_t nvmx_get(const nvmx_vmcs12_t *v, uint32_t encoding);
void nvmx_set(nvmx_vmcs12_t *v, uint32_t encoding, uint64_t value);

/* ===========================================================================
 * Capabilities reported to L1
 * ===========================================================================
 */

/* What L0's processor and policy allow (from vmx_caps_t and the guest CPU
 * policy). */
typedef struct {
    uint32_t pin1, proc1, proc2_1, exit1, entry1;   /* allowed-1 settings */
    bool     ept, vpid, unrestricted_guest;
    uint64_t misc;                  /* L0's IA32_VMX_MISC */
    uint64_t ept_cap;               /* L0's IA32_VMX_EPT_VPID_CAP */
    uint64_t cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1;
    uint64_t cr4_guest_allowed;     /* CR4 bits a guest may set */
    unsigned maxphyaddr;
    unsigned linear_bits;           /* 48, or 57 with LA57 */
} nvmx_host_caps_t;

/* The emulated VMX: allowed-0 (must be 1) and allowed-1 settings of each
 * control and the values of the capability MSRs. The allowed-0 settings are
 * those of the TRUE_* MSRs (IA32_VMX_BASIC bit 55 is reported): the
 * default1 controls the TRUE MSRs let L1 clear (CR3-load/store exiting,
 * save/load debug controls) are emulated. The non-TRUE MSRs report every
 * default1 control as must-be-1, as on hardware. */
typedef struct {
    uint32_t pin0, pin1, proc0, proc1, proc2_0, proc2_1;
    uint32_t exit0, exit1, entry0, entry1;
    uint64_t basic, misc, vmcs_enum, ept_vpid_cap;
    uint64_t cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1;
    unsigned maxphyaddr, linear_bits, cr3_targets;
} nvmx_caps_t;

void nvmx_caps_build(const nvmx_host_caps_t *h, nvmx_caps_t *c);

/* RDMSR of a VMX capability MSR (0x480-0x492). Returns 1 with *value set,
 * -1 when the MSR does not exist for L1 (#GP: VMFUNC and PROCBASED_CTLS3
 * are not reported), 0 when @msr is not a VMX MSR. */
int nvmx_caps_rdmsr(const nvmx_caps_t *c, uint32_t msr, uint64_t *value);

/* EPT_VPID_CAP bits used below */
#define NVMX_EPT_CAP_EXEC_ONLY      (1ULL << 0)
#define NVMX_EPT_CAP_WALK4          (1ULL << 6)
#define NVMX_EPT_CAP_UC             (1ULL << 8)
#define NVMX_EPT_CAP_WB             (1ULL << 14)
#define NVMX_EPT_CAP_2M             (1ULL << 16)
#define NVMX_EPT_CAP_1G             (1ULL << 17)
#define NVMX_EPT_CAP_INVEPT         (1ULL << 20)
#define NVMX_EPT_CAP_AD             (1ULL << 21)
#define NVMX_EPT_CAP_INVEPT_SINGLE  (1ULL << 25)
#define NVMX_EPT_CAP_INVEPT_ALL     (1ULL << 26)
#define NVMX_VPID_CAP_INVVPID       (1ULL << 32)
#define NVMX_VPID_CAP_ADDR          (1ULL << 40)
#define NVMX_VPID_CAP_SINGLE        (1ULL << 41)
#define NVMX_VPID_CAP_ALL           (1ULL << 42)
#define NVMX_VPID_CAP_SINGLE_GLOBAL (1ULL << 43)

/* ===========================================================================
 * VMX instruction checks
 * ===========================================================================
 */

/* L1's state as the instruction sees it (guest-visible CR0/CR4). */
typedef struct {
    bool     vmxon;         /* in VMX operation */
    bool     cr0_pe;
    bool     cr4_vmxe;
    bool     rflags_vm;
    bool     efer_lma;
    bool     cs_l;
    unsigned cpl;
} nvmx_cpu_t;

#define NVMX_INSN_OK    0
#define NVMX_INSN_UD    1   /* #UD */
#define NVMX_INSN_GP    2   /* #GP(0) */

/* The exception checks done before a VMX instruction's own checks (SDM
 * Vol. 3C ch. 31 pseudocode). @reason is the basic exit reason of the
 * instruction (VMX_EXIT_VMXON ...). For VMXON outside VMX operation the
 * CR0/CR4 fixed-bit check is nvmx_vmxon_cr_ok(). */
int nvmx_insn_precheck(const nvmx_cpu_t *s, uint32_t reason);
bool nvmx_vmxon_cr_ok(const nvmx_caps_t *c, uint64_t cr0, uint64_t cr4);

/* A VMXON / VMPTRLD / VMCLEAR operand: 4 KiB aligned, within MAXPHYADDR. */
bool nvmx_vmcs_ptr_ok(const nvmx_caps_t *c, uint64_t pa);

/* The revision dword of a VMXON region: our revision, bit 31 clear. */
bool nvmx_revision_ok(uint32_t revision_dword);

/* VMPTRLD: our revision in bits 30:0; bit 31 (shadow VMCS) only when VMCS
 * shadowing is offered. */
bool nvmx_vmptrld_revision_ok(const nvmx_caps_t *c, uint32_t revision_dword);

typedef bool (*nvmx_read_fn)(void *ctx, uint64_t pa, void *dst, uint64_t len);

/* L2's VMREAD (@write false) / VMWRITE of @field: NVMX_SHADOW_EXIT (a VM
 * exit to L1) or NVMX_SHADOW_EMULATE (done on the shadow VMCS the VMCS
 * link pointer names). @rd reads L1 memory (the bitmaps). */
#define NVMX_SHADOW_EMULATE 0
#define NVMX_SHADOW_EXIT    1
int nvmx_shadow_route(const nvmx_vmcs12_t *v, bool write, uint64_t field,
                      nvmx_read_fn rd, void *ctx);

/* VM-entry checks, in SDM order. Each returns 0 if the VMCS12 passes:
 *   controls    -> VM-instruction error 7 (VMfailValid)
 *   host state  -> VM-instruction error 8 (VMfailValid)
 *   guest state -> a nonzero NVMX_GS_* code: VM entry fails with a
 *                  "VM-entry failure due to invalid guest state" exit
 *                  (reason 33 | bit 31) to L1.
 * Which checks are made is listed in vmx_nested_core.c and in
 * docs/architecture/virtualization.md. */
/* @rd reads L1 memory (the virtual-APIC page's VTPR, the VMCS a link
 * pointer names, PAE PDPTEs when L1 does not use EPT); NULL fails those
 * reads. */
int nvmx_check_controls(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                        nvmx_read_fn rd, void *ctx);
int nvmx_check_host_state(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                          bool l1_ia32e);
int nvmx_check_guest_state(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                           nvmx_read_fn rd, void *ctx);
const char *nvmx_guest_check_name(int code);
uint64_t nvmx_guest_check_qual(int code);

/* L2's PAE PDPTEs when VM entry loads them (CR0.PG, CR4.PAE, not IA-32e):
 * the VMCS12 fields with EPT12, else the four entries at CR3 in L1 memory.
 * Returns false if one is present with reserved bits set, or unreadable;
 * the four entries are 0 when L2 does not use PAE paging. */
bool nvmx_guest_pdptes(const nvmx_caps_t *c, const nvmx_vmcs12_t *v,
                       nvmx_read_fn rd, void *ctx, uint64_t pdpte[4]);

bool nvmx_eptp_ok(const nvmx_caps_t *c, uint64_t eptp);

/* INVEPT / INVVPID type and descriptor checks: 0, or 28 (VMfailValid,
 * "invalid operand to INVEPT/INVVPID"). */
int nvmx_invept_check(const nvmx_caps_t *c, uint64_t type,
                      const uint64_t desc[2]);
int nvmx_invvpid_check(const nvmx_caps_t *c, uint64_t type,
                       const uint64_t desc[2]);

/* ===========================================================================
 * VMCS02 control merge
 * ===========================================================================
 */

/* L0's controls for L1 (VMCS01). */
typedef struct {
    uint32_t pin, proc, proc2, exit, entry;
    uint32_t exception_bitmap;
    uint64_t tsc_offset;
    uint32_t pin0, pin1, proc0, proc1, proc2_0, proc2_1;    /* hardware */
    uint32_t exit0, exit1, entry0, entry1;
    bool     vpid02;            /* give L2 its own VPID */
} nvmx_l0_ctls_t;

typedef struct {
    uint32_t pin, proc, proc2, exit, entry;
    uint32_t exception_bitmap, pf_mask, pf_match, cr3_target_count;
    uint64_t tsc_offset;
    uint64_t cr0_mask, cr4_mask, cr0_shadow, cr4_shadow;
    bool     use_ept12;         /* L1 enabled EPT: EPT02 shadows EPT12 */
} nvmx_ctls02_t;

/* VMCS02 controls: the exits L1 asked for, plus the exits L0 needs (HLT,
 * every I/O port and MSR, every CR0/CR4 bit), on L0's hardware. L1's I/O
 * and MSR bitmaps are consulted on each exit instead of being merged. */
void nvmx_merge_controls(const nvmx_vmcs12_t *v, const nvmx_l0_ctls_t *l0,
                         nvmx_ctls02_t *out);

/* Guest-state fields copied as-is between VMCS12 and VMCS02 (segments,
 * descriptor tables, RSP/RIP/RFLAGS, interruptibility, activity, pending
 * debug exceptions, SYSENTER). CR0/CR3/CR4, DR7, EFER and the PDPTEs are
 * handled separately. */
extern const uint16_t nvmx_guest_copy_fields[];
extern const unsigned nvmx_guest_copy_count;

/* ===========================================================================
 * L2 exits
 * ===========================================================================
 */

typedef struct {
    uint32_t reason;        /* basic exit reason, bits 15:0 */
    bool     entry_failure; /* bit 31 of the exit reason */
    uint64_t qual;
    uint32_t intr_info;     /* VM-exit interruption information */
    uint32_t intr_error;
    uint64_t cr_src;        /* source value of MOV to CR */
    uint32_t msr;           /* ECX of RDMSR / WRMSR */
} nvmx_exit_t;

#define NVMX_EXIT_TO_L0     0   /* L0 handles it and resumes L2 */
#define NVMX_EXIT_TO_L1     1   /* reflect to L1 */
#define NVMX_EXIT_EPT       2   /* walk EPT12 to decide (nvmx_ept_compose) */

/* Who handles an L2 exit: L1 when its VMCS12 controls (and its I/O and MSR
 * bitmaps, read with @rd from L1 memory) ask for the exit, L0 otherwise. */
int nvmx_exit_owner(const nvmx_vmcs12_t *v, const nvmx_exit_t *e,
                    nvmx_read_fn rd, void *ctx);

/* Exit information written to VMCS12 on a reflected exit. */
typedef struct {
    uint32_t reason;
    uint64_t qual, guest_linear, guest_phys;
    uint32_t intr_info, intr_error, idt_info, idt_error;
    uint32_t instr_len, instr_info;
} nvmx_exit_rec_t;

/* Record an exit in VMCS12 and clear the valid bit of the VM-entry
 * interruption information (VM exits clear it). */
void nvmx_vmexit_record(nvmx_vmcs12_t *v, const nvmx_exit_rec_t *r);

/* L1's state after a VM exit: the VMCS12 host-state area as loaded by the
 * processor (SDM Vol. 3C 28.5). Segments are in VMCS order: ES CS SS DS
 * FS GS LDTR TR. */
typedef struct {
    uint16_t sel;
    uint64_t base;
    uint32_t limit;
    uint32_t ar;
} nvmx_seg_t;

typedef struct {
    uint64_t cr0, cr3, cr4, efer;
    bool     ia32e;
    nvmx_seg_t seg[8];
    uint64_t gdtr_base, idtr_base;
    uint32_t gdtr_limit, idtr_limit;
    uint64_t rip, rsp, rflags, dr7;
    uint64_t sysenter_cs, sysenter_esp, sysenter_eip;
} nvmx_l1_state_t;

/* @cur_cr0 is CR0 at the time of the exit (bits the load leaves alone),
 * @cur_efer L1's IA32_EFER (used when "load IA32_EFER" is 0). */
void nvmx_load_host_state(const nvmx_vmcs12_t *v, uint64_t cur_cr0,
                          uint64_t cur_efer, nvmx_l1_state_t *s);

/* ===========================================================================
 * Nested EPT
 * ===========================================================================
 */

#define NVMX_EPT_OK         0
#define NVMX_EPT_VIOLATION  1   /* not present, or the access is not allowed */
#define NVMX_EPT_MISCONFIG  2   /* reserved bits, W without R, bad memtype */
#define NVMX_EPT_L0_MISS    3   /* compose: EPT12 maps to an L1 address that
                                   is not RAM in EPT01 */

typedef struct {
    int      status;
    uint64_t pa;            /* translated address (OK) */
    uint8_t  perms;         /* AND of bits 2:0 over the entries walked */
    uint8_t  level;         /* leaf level: 1 = 4 KiB, 2 = 2 MiB, 3 = 1 GiB */
    uint8_t  memtype;       /* leaf memory type */
} nvmx_ept_walk_t;

/* Walk a 4-level EPT whose tables are read with @rd. @cap is the
 * EPT_VPID_CAP the tables were built against (large pages, execute-only). */
void nvmx_ept_walk(nvmx_read_fn rd, void *ctx, uint64_t eptp, uint64_t gpa,
                   unsigned maxphyaddr, uint64_t cap, nvmx_ept_walk_t *w);

typedef struct {
    int      status;
    uint64_t gpa1;          /* L1 guest-physical address (EPT12 output) */
    uint64_t hpa;           /* host-physical address of the 4 KiB page */
    uint8_t  perms;         /* EPT02 permissions: EPT12 AND EPT01 */
    uint8_t  perms12;       /* EPT12 permissions, for the exit qualification */
    uint8_t  memtype;       /* EPT01 leaf memory type */
} nvmx_ept_comp_t;

/* Translate L2 guest-physical @gpa2 for @access (bit 0 read, 1 write,
 * 2 execute) through EPT12 (in L1 memory, @rd12) and then EPT01 (L0's
 * tables, @rd01). EPT02 maps 4 KiB pages whatever the leaf sizes. */
void nvmx_ept_compose(nvmx_read_fn rd12, void *ctx12, uint64_t eptp12,
                      uint64_t cap12,
                      nvmx_read_fn rd01, void *ctx01, uint64_t eptp01,
                      uint64_t cap01, unsigned maxphyaddr,
                      uint64_t gpa2, unsigned access, nvmx_ept_comp_t *out);

typedef bool (*nvmx_or_fn)(void *ctx, uint64_t pa, uint64_t bits);

/* EPT12 accessed/dirty flags (EPTP bit 6): after @gpa translated for
 * @access, set A in every entry walked and D in the leaf on a write (with
 * @or64, an atomic OR into L1 memory). Returns whether the leaf is dirty
 * (true without EPTP bit 6); false also when the walk fails. */
bool nvmx_ept_set_ad(nvmx_read_fn rd, nvmx_or_fn or64, void *ctx,
                     uint64_t eptp, uint64_t gpa, unsigned maxphy,
                     unsigned access);

/* Exit qualification of an EPT violation reflected to L1: the access bits,
 * linear-address bits and NMI unblocking from the hardware exit, and the
 * EPT12 permissions in bits 5:3. */
uint64_t nvmx_ept_violation_qual(uint64_t hw_qual, uint8_t perms12);

/* ===========================================================================
 * MSR-load and MSR-store areas
 * ===========================================================================
 */

#define NVMX_MSR_AREA_MAX   512     /* IA32_VMX_MISC bits 27:25 = 0 */

typedef bool (*nvmx_write_fn)(void *ctx, uint64_t pa, const void *src, uint64_t len);
typedef bool (*nvmx_msr_get_fn)(void *ctx, uint32_t msr, uint64_t *value);
typedef bool (*nvmx_msr_set_fn)(void *ctx, uint32_t msr, uint64_t value);

/* May @msr appear in a load (VM-entry / VM-exit MSR-load) or store
 * (VM-exit MSR-store) list? Never the x2APIC range or IA32_SMBASE; a load
 * also not FS/GS base or IA32_SMM_MONITOR_CTL. */
bool nvmx_msr_index_ok(uint32_t msr, bool load);

/* Load the @count entries at @addr (read with @rd) with @set, in order.
 * Returns 0, or the 1-based index of the entry that failed (reserved bits,
 * an index that may not be loaded, a value @set refuses, an unreadable
 * entry, more than NVMX_MSR_AREA_MAX entries); the entries before it stay
 * loaded, as on hardware. */
uint32_t nvmx_msr_load(uint64_t addr, uint64_t count, nvmx_read_fn rd,
                       void *rctx, nvmx_msr_set_fn set, void *sctx);

/* Store the @count MSRs named at @addr with @get into each entry's data
 * (written with @wr). Returns 0 or the 1-based failing index. */
uint32_t nvmx_msr_store(uint64_t addr, uint64_t count, nvmx_read_fn rd,
                        nvmx_write_fn wr, void *mctx, nvmx_msr_get_fn get,
                        void *gctx);

/* ---------------------------------------------------------------------------
 * APIC virtualization for L2 on L1's virtual-APIC page (4 KiB, @page).
 * The guest interrupt status is RVI (bits 7:0) and SVI (bits 15:8).
 * ---------------------------------------------------------------------------
 */

/* Posted-interrupt processing (SDM Vol. 3C 30.6) on L1's descriptor @pid
 * (64 bytes: PIR bits 255:0, ON bit 256): clears ON, ORs PIR into VIRR,
 * clears PIR and raises RVI to the highest posted vector. Returns that
 * vector, or -1 if PIR was empty. */
int nvmx_pi_process(uint8_t *page, uint8_t *pid, uint16_t *status);

/* An RDMSR/WRMSR of L2 that L1's MSR bitmap does not intercept, with
 * "virtualize x2APIC mode" in VMCS12 (SDM Vol. 3C 30.5):
 *  NVMX_X2_NORMAL    not virtualized: L1's own x2APIC MSR (L0 handles it);
 *  NVMX_X2_DONE      done on the virtual-APIC page (RDMSR: *value);
 *  NVMX_X2_GP        #GP(0) to L2;
 *  NVMX_X2_TPR_EXIT  done, then a TPR-below-threshold exit to L1;
 *  NVMX_X2_EOI_EXIT  done, then an EOI-induced exit to L1 (*value: the
 *                    vector, its exit qualification).
 * With virtual-interrupt delivery the caller lets VM entry do PPR
 * virtualization and the evaluation of pending virtual interrupts. */
#define NVMX_X2_NORMAL      0
#define NVMX_X2_DONE        1
#define NVMX_X2_GP          2
#define NVMX_X2_TPR_EXIT    3
#define NVMX_X2_EOI_EXIT    4
typedef struct {
    uint32_t proc2;             /* VMCS12 secondary controls */
    uint32_t tpr_threshold;
    uint64_t eoi_exit[4];       /* EOI-exit bitmap 0-3 */
} nvmx_apicv_t;
int nvmx_x2apic_msr(const nvmx_apicv_t *a, bool write, uint32_t msr,
                    uint64_t *value, uint8_t *page, uint16_t *status);

/* ===========================================================================
 * Glue (boot/common/vmx_nested.c)
 * ===========================================================================
 */

/* Allocate a vCPU's nested state and turn nested VMX on for it. */
int  nvmx_enable(vmx_vcpu_t *vcpu);
void nvmx_free(vmx_vcpu_t *vcpu);
bool nvmx_enabled(const vmx_vcpu_t *vcpu);

/* L2's slice: after each VMLAUNCH/VMRESUME of L1, L2 runs until its next
 * VM exit or for @tsc TSC cycles (VMX-preemption timer) before an
 * interrupt for L1 takes it out (nvmx_l1_interrupt() says NVMX_IRQ_LATER
 * meanwhile). 0, the default, turns it off. An L1 hypervisor under a slow
 * L0 otherwise finds an interrupt of its own pending at every VM entry
 * (its timer comes round before its exit handling is done) and L2 never
 * runs an instruction. No slice without the preemption timer in L0. */
void nvmx_set_l2_slice(vmx_vcpu_t *vcpu, uint64_t tsc);
bool nvmx_in_l2(const vmx_vcpu_t *vcpu);

/* The launched flag of the VMCS the next VM entry uses (VMCS01 or VMCS02). */
bool *nvmx_launched_flag(vmx_vcpu_t *vcpu);

/* Capability MSRs and IA32_FEATURE_CONTROL: 1 handled, -1 #GP, 0 not a
 * nested-VMX MSR (or nested VMX is off). */
int nvmx_rdmsr(vmx_vcpu_t *vcpu, uint32_t msr, uint64_t *value);

/* CPUID.1:ECX.VMX for this vCPU. */
bool nvmx_cpuid_vmx(const vmx_vcpu_t *vcpu);

/* CR4 bits nested VMX adds to what L1 may set (VMXE). */
uint64_t nvmx_cr4_allowed(const vmx_vcpu_t *vcpu);

/* In VMX operation CR0 and CR4 must keep the VMX fixed bits (#GP if not). */
bool nvmx_cr_write_ok(const vmx_vcpu_t *vcpu, int cr, uint64_t value);

#define NVMX_RES_CONTINUE   0   /* resume (L1 or L2) */
#define NVMX_RES_NOT_MINE   1   /* not a nested-VMX exit: handle normally */
#define NVMX_RES_ERROR      (-1)
#define NVMX_RES_MMIO       2   /* L2 accessed an L1 address L0 emulates:
                                   nvmx_l2_mmio_gpa() names it, emulate the
                                   instruction (nvmx_l2_ram_read) and resume */

/* An exit from L1 with VMX instruction reason @reason (VMCALL included). */
int nvmx_handle_l1_exit(vmx_vcpu_t *vcpu, uint32_t reason);

/* An exit while L2 runs: reflected to L1, handled here (EPT02), or left to
 * the caller's normal handler on VMCS02 (NVMX_RES_NOT_MINE). */
int nvmx_handle_l2_exit(vmx_vcpu_t *vcpu);

/* After NVMX_RES_MMIO: the L1 guest-physical address (EPT12's output for
 * the faulting L2 address) the device access goes to. */
uint64_t nvmx_l2_mmio_gpa(const vmx_vcpu_t *vcpu);

/* A guest_ram_read_fn over L2 memory (ctx: the vCPU): L2 guest-physical
 * addresses translated through EPT12, then read from L1 memory. Refuses
 * a range that is not L1 RAM. */
bool nvmx_l2_ram_read(void *ctx, uint64_t gpa2, void *dst, uint64_t len);

/* Before every VM entry: while L2 runs, program VMCS02's preemption timer
 * with the nearer of L1's and L0's deadlines. */
void nvmx_prepare_entry(vmx_vcpu_t *vcpu);

/* The run loop's guest RDMSR/WRMSR emulation (on the current VMCS), used
 * for the VM-entry/VM-exit MSR-load and MSR-store areas. */
typedef bool (*nvmx_vcpu_msr_rd_fn)(vmx_vcpu_t *vcpu, uint32_t msr, uint64_t *value);
typedef bool (*nvmx_vcpu_msr_wr_fn)(vmx_vcpu_t *vcpu, uint32_t msr, uint64_t value);
void nvmx_set_msr_ops(nvmx_vcpu_msr_rd_fn rd, nvmx_vcpu_msr_wr_fn wr);

/* L0 has an external interrupt for L1 (its virtual PIC or LAPIC):
 *  NVMX_IRQ_TO_CURRENT  L2 is not running, or L1 does not use
 *                       external-interrupt exiting: inject it as usual
 *                       into the current guest (L1, or L2);
 *  NVMX_IRQ_EXITED      L2 exited to L1 with an external-interrupt exit;
 *                       with L1's "acknowledge interrupt on exit" @take
 *                       gave the vector (the exit carries it), else the
 *                       interrupt is still pending for L1;
 *  NVMX_IRQ_LATER       not now (an event L1 injected into L2 goes
 *                       first, or @take had none): try after the next exit;
 *  NVMX_IRQ_POSTED      the vector was L1's posted-interrupt notification
 *                       vector: the descriptor's interrupts are now L2's
 *                       pending virtual interrupts; L2 resumes.
 * @take returns the vector it acknowledges, or < 0. */
#define NVMX_IRQ_TO_CURRENT 0
#define NVMX_IRQ_EXITED     1
#define NVMX_IRQ_LATER      2
#define NVMX_IRQ_POSTED     3   /* L1's posted-interrupt notification vector:
                                   processed into L2's virtual interrupts */
int nvmx_l1_interrupt(vmx_vcpu_t *vcpu, int (*take)(void *ctx), void *ctx);

/* VMLAUNCH/VMRESUME of VMCS02 failed (VMfail): report it to L1. */
void nvmx_entry_failed(vmx_vcpu_t *vcpu);

typedef struct {
    uint64_t l1_vmx_exits;      /* VMX instructions emulated */
    uint64_t l2_entries;        /* emulated VMLAUNCH/VMRESUME into L2 */
    uint64_t l2_exits;
    uint64_t reflected;         /* exits reflected to L1 */
    uint64_t ept02_fills;       /* EPT02 entries built from EPT12 x EPT01 */
    uint64_t ept02_flushes;     /* EPT02 dropped (INVEPT, EPTP12 change) */
    uint64_t invvpid;           /* emulated INVVPIDs */
    uint64_t l2_mmio;           /* L2 accesses to L0 MMIO behind EPT12 */
    uint64_t l2_shadow;         /* L2 VMREAD/VMWRITE done on a shadow VMCS */
    uint64_t v12_shared;        /* VMPTRLD of a VMCS12 current on another
                                   vCPU of the VM (shared cache) */
    uint64_t l1_irq_exits;      /* L1 interrupts delivered as
                                   external-interrupt exits from L2 */
    uint64_t posted;            /* posted-interrupt notifications processed */
    uint64_t x2apic;            /* L2 x2APIC MSR accesses virtualized */
} nvmx_stats_t;

void nvmx_get_stats(const vmx_vcpu_t *vcpu, nvmx_stats_t *out);

#endif /* QUANTAVIRT_BOOT_VMX_NESTED_H */
