/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 virtual machine
 * File: hypervisor/arch/aarch64/vm/vm.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * A VM: stage-2 address space, a virtual GICv3 (distributor and one
 * redistributor per vCPU), and up to VM_MAX_VCPUS vCPUs, each pinned to
 * a physical CPU. What runs a guest operating system on top of the EL2
 * world switch (el2_entry.S) and exit decoding (el2_exit.c):
 *
 *   vCPU power   PSCI CPU_ON / CPU_OFF / AFFINITY_INFO / SYSTEM_OFF /
 *                SYSTEM_RESET from the guest (HVC, or trapped SMC). A
 *                vCPU starts powered off; vm_vcpu_start() is the boot
 *                vCPU's "firmware".
 *   interrupts   physical interrupts are taken to EL2 (HCR_EL2.IMO) and
 *                read here: the virtual timer's (PPI 27) and passed-
 *                through SPIs (vm_forward_spi) go to the guest through
 *                list registers with HW = 1, left active until the guest
 *                deactivates them; the rest (the kick SGI, the vGIC
 *                maintenance interrupt) are the hypervisor's.
 *   IPIs         a guest's ICC_SGI1R_EL1 write traps here; the target
 *                vCPUs' SGIs go pending and their CPUs get a kick SGI.
 *   timer        the guest owns the EL1 virtual timer (CNTV_*, switched
 *                with the vCPU by el2_entry.S); the EL1 physical timer
 *                traps (CNTHCTL_EL2.EL1PCEN = 0) and reads as zero.
 *   FP/SIMD      switched lazily: CPTR_EL2.TFP traps a vCPU's first use
 *                on a CPU whose registers belong to another vCPU.
 *   ID registers trapped (HCR_EL2.TID3); features the hypervisor does not
 *                switch or virtualise (SVE, SME, MTE, pointer
 *                authentication, SPE, trace, AMU, MPAM) read as absent.
 *   MMIO         the vGIC's registers, then the regions added with
 *                vm_add_mmio; anything else stops the VM.
 *
 * One vCPU per physical CPU (vm_pcpu_loop) is the configuration the
 * timer forwarding assumes: a vCPU's timer interrupt is the physical PPI
 * of the CPU it runs on. A caller may run several vCPUs on one CPU with
 * vm_vcpu_run (the boot test does, for the FP switch) as long as they do
 * not use the timer.
 *
 * Locking: vm->lock covers the vGIC and vCPU power state; everything else
 * belongs to the vCPU's own CPU.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_VM_H
#define QUANTAVIRT_AARCH64_VM_H

#include <stdint.h>

#include "../el2/el2.h"
#include "../gic/gic.h"
#include "../include/aarch64_hw.h"
#include "../stage2/stage2.h"

#define VM_MAX_VCPUS VGIC_MAX_CPUS
#define VM_MAX_PCPUS 16
#define VM_MAX_MMIO 8
#define VM_MAX_FWD_SPIS 8

#define VM_VCPU_OFF 0
#define VM_VCPU_ON_PENDING 1
#define VM_VCPU_ON 2

/* vm->shutdown */
#define VM_RUNNING 0
#define VM_SHUTDOWN_OFF 1   /* PSCI SYSTEM_OFF */
#define VM_SHUTDOWN_RESET 2 /* PSCI SYSTEM_RESET */
#define VM_SHUTDOWN_ERROR 3 /* an exit the VM could not handle */
#define VM_SHUTDOWN_HOST 4  /* the host (an hvc handler) stopped it */

/* vm_vcpu_run() */
#define VM_RUN_OFF 0      /* the vCPU powered off (CPU_OFF) */
#define VM_RUN_SHUTDOWN 1 /* the VM shut down */
#define VM_RUN_HOST 2     /* the hvc handler asked to return */
#define VM_RUN_ERROR (-1)

/* Guest IPA layout of the virtual GIC (QEMU virt's) */
#define VM_GICD_IPA 0x08000000ULL
#define VM_GICR_IPA 0x080A0000ULL

/* Guest RAM: executable normal memory */
#define VM_S2_RAM ((S2_NORMAL_MEMORY & ~S2_XN_MASK) | S2_XN_EXEC)

struct vm;
struct vm_vcpu;

/* MMIO handler: off is from the region's base. A read stores *val.
 * Returns 0, or -1 to stop the VM. */
typedef int (*vm_mmio_fn)(struct vm *vm, struct vm_vcpu *v, void *opaque,
                          uint64_t off, int size, int write, uint64_t *val);

typedef struct {
    uint64_t base, size;
    vm_mmio_fn fn;
    void *opaque;
} vm_mmio_t;

typedef struct {
    uint64_t exits;
    uint64_t irqs;          /* physical interrupts taken during guest run */
    uint64_t vtimer_irqs;   /* of which the virtual timer's */
    uint64_t fwd_irqs;      /* of which passed-through SPIs */
    uint64_t sgis_sent;     /* guest SGIs (ICC_SGI1R_EL1 writes) */
    uint64_t kicks_sent;    /* physical kick SGIs to other CPUs */
    uint64_t mmio;
    uint64_t psci;
    uint64_t fp_switches;   /* lazy FP/SIMD loads */
    uint64_t id_reads;      /* trapped ID register reads */
    uint64_t undefs;        /* UNDEFINED injected into the guest */
    uint64_t last_undef_esr, last_undef_pc; /* the last one's exit */
} vm_vcpu_stats_t;

typedef struct vm_vcpu {
    vcpu_state_t st; /* world-switch state: first (16-byte aligned FP) */
    struct vm *vm;
    uint32_t id;
    uint32_t pcpu;            /* the physical CPU it runs on */
    volatile uint32_t power;  /* VM_VCPU_* (under vm->lock) */
    uint64_t on_entry, on_context;
    vm_vcpu_stats_t stats;
} vm_vcpu_t;

typedef struct vm {
    s2_context_t s2;
    vgic_t vgic;
    qv_spinlock_t lock;
    uint32_t nr_vcpus;
    uint64_t hcr;      /* HCR_EL2 for every vCPU */
    vm_vcpu_t vcpu[VM_MAX_VCPUS];
    vm_mmio_t mmio[VM_MAX_MMIO];
    uint32_t nr_mmio;
    uint32_t fwd_spi[VM_MAX_FWD_SPIS];
    uint32_t nr_fwd_spis;
    volatile int shutdown; /* VM_RUNNING or VM_SHUTDOWN_* */
    /* VM_SHUTDOWN_ERROR: the exit that stopped it */
    struct {
        uint32_t vcpu;
        uint64_t esr, pc, ipa, exc;
    } err;
    /* HVC/SMC calls that are not PSCI: 0 = handled, resume the guest
     * (the handler sets x0...); VM_RUN_HOST = return from vm_vcpu_run;
     * < 0 = stop the VM. Without a handler such a call returns -1
     * (NOT_SUPPORTED) in x0. */
    int (*hvc)(struct vm *vm, vm_vcpu_t *v);
    void *opaque;
} vm_t;

/* Set up a VM with nr_vcpus vCPUs (all off), nr_spis virtual SPIs and an
 * IPA space of ipa_bits. Returns 0 or -1. */
int vm_init(vm_t *vm, uint16_t vmid, uint32_t nr_vcpus, uint32_t nr_spis,
            uint8_t ipa_bits);

/* Map [ipa, ipa + size) to pa with stage-2 attributes (VM_S2_RAM,
 * S2_DEVICE_MEMORY, ...), with the largest blocks that fit. */
int vm_map(vm_t *vm, uint64_t ipa, uint64_t pa, uint64_t size, uint64_t attrs);

int vm_add_mmio(vm_t *vm, uint64_t base, uint64_t size, vm_mmio_fn fn, void *opaque);

/* Pass physical SPI intid through to the guest as the same virtual SPI:
 * it follows the guest's enable and routing (to the CPU of the vCPU the
 * guest routes it to) and is deactivated by the guest. */
int vm_forward_spi(vm_t *vm, uint32_t intid);

/* Power on vCPU id at entry with x0 = context (the guest's PSCI CPU_ON,
 * or the host for the boot vCPU). Returns a PSCI status. */
int64_t vm_vcpu_start(vm_t *vm, uint32_t id, uint64_t entry, uint64_t context);

/* Run vCPU id on this CPU until it powers off, the VM shuts down, or the
 * hvc handler returns VM_RUN_HOST. The vCPU must be on (or about to be). */
int vm_vcpu_run(vm_t *vm, uint32_t id);

/* Dedicate this CPU to vCPU id: wait while it is off, run it while it is
 * on, until the VM shuts down. Returns vm->shutdown. */
int vm_pcpu_loop(vm_t *vm, uint32_t id);

/* Stop the VM (every vCPU's CPU is kicked out of its guest). */
void vm_shutdown(vm_t *vm, int reason);

/* For tests and diagnostics */
uint64_t vm_sanitize_id_reg(uint32_t crm, uint32_t op2, uint64_t val);
void vm_inject_undef(vm_vcpu_t *v);
int64_t vm_psci(vm_t *vm, vm_vcpu_t *v, int *stop);

/* el2/fpsimd.S */
void fpsimd_save(vcpu_fp_regs_t *fp);
void fpsimd_restore(const vcpu_fp_regs_t *fp);

#endif /* QUANTAVIRT_AARCH64_VM_H */
