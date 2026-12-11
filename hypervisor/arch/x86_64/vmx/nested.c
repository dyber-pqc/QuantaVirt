/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - VMX instruction exits on the struct-vcpu path
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Nested Intel VMX is implemented on the VMX path the hypervisor boots and
 * CI runs: boot/common/vmx_nested.c (instruction emulation, VMCS02, exit
 * reflection, EPT02) and boot/common/vmx_nested_core.c (VMCS12 layout,
 * capability MSRs, VM-entry checks, control merge, exit routing, EPT12 x
 * EPT01 composition), declared in boot/include/boot/vmx_nested.h.
 *
 * This file only serves hypervisor/arch/x86_64/vmx/vmexit.c, the
 * struct-vcpu exit dispatcher, which no booted configuration uses. Its
 * guests are not offered VMX (CPUID.1:ECX.VMX is clear), so each VMX
 * instruction raises #UD, as on a processor without VMX. The earlier
 * scaffold here (a VMCS12 cache whose field slots collided, e.g. 0x0800
 * and 0x6800) was replaced by the boot/common implementation.
 */

#include <quantavirt/types.h>
#include <quantavirt/vcpu_types.h>

/* From exception.c */
extern void vmx_inject_ud(struct vcpu *vcpu);

static int vmx_insn_ud(struct vcpu *vcpu)
{
    vmx_inject_ud(vcpu);
    return 0;
}

int handle_vmxon(struct vcpu *vcpu)    { return vmx_insn_ud(vcpu); }
int handle_vmxoff(struct vcpu *vcpu)   { return vmx_insn_ud(vcpu); }
int handle_vmptrld(struct vcpu *vcpu)  { return vmx_insn_ud(vcpu); }
int handle_vmclear(struct vcpu *vcpu)  { return vmx_insn_ud(vcpu); }
int handle_vmptrst(struct vcpu *vcpu)  { return vmx_insn_ud(vcpu); }
int handle_vmread(struct vcpu *vcpu)   { return vmx_insn_ud(vcpu); }
int handle_vmwrite(struct vcpu *vcpu)  { return vmx_insn_ud(vcpu); }
int handle_vmlaunch(struct vcpu *vcpu) { return vmx_insn_ud(vcpu); }
int handle_vmresume(struct vcpu *vcpu) { return vmx_insn_ud(vcpu); }
int handle_invept(struct vcpu *vcpu)   { return vmx_insn_ud(vcpu); }
int handle_invvpid(struct vcpu *vcpu)  { return vmx_insn_ud(vcpu); }
