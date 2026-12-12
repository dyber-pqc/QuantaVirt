/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - minimal KVM guest for the nested-VMX CI check
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Runs inside the Linux guest of QuantaVirt (nested_vmx=1), where the
 * guest's own kvm-intel module makes QuantaVirt's emulated VMX run an L2:
 * KVM_CREATE_VM, one vCPU in real mode on one page of guest memory, a few
 * instructions (an OUT that KVM reports to us, then HLT), and a check of
 * each exit. Prints QV-KVM-L2-PASS or QV-KVM-L2-FAIL.
 *
 * Built static on the CI runner: gcc -static -O2 kvm-l2-test.c
 */

#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define GUEST_ADDR  0x1000

static int fail(const char *what)
{
    printf("QV-KVM-L2-FAIL: %s (%s)\n", what, strerror(errno));
    fflush(stdout);
    return 1;
}

int main(void)
{
    /* Real mode at 0000:1000:
     *   mov al, 0x42 ; out 0x10, al ; mov bx, 0x1234 ; add bx, ax ; hlt */
    static const uint8_t code[] = {
        0xB0, 0x42,             /* mov al, 0x42 */
        0xE6, 0x10,             /* out 0x10, al */
        0xBB, 0x34, 0x12,       /* mov bx, 0x1234 */
        0x01, 0xC3,             /* add bx, ax */
        0xF4,                   /* hlt */
    };

    int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0)
        return fail("open /dev/kvm");
    int api = ioctl(kvm, KVM_GET_API_VERSION, 0);
    if (api != KVM_API_VERSION)
        return fail("KVM_GET_API_VERSION");
    int vm = ioctl(kvm, KVM_CREATE_VM, 0);
    if (vm < 0)
        return fail("KVM_CREATE_VM");

    /* Only used when the VT-x KVM sees lacks unrestricted guest. */
    if (ioctl(vm, KVM_SET_TSS_ADDR, 0xfffbd000UL) < 0)
        return fail("KVM_SET_TSS_ADDR");
    uint64_t ident = 0xfffbc000;
    if (ioctl(vm, KVM_SET_IDENTITY_MAP_ADDR, &ident) < 0)
        return fail("KVM_SET_IDENTITY_MAP_ADDR");

    uint8_t *mem = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        return fail("mmap guest memory");
    memcpy(mem, code, sizeof(code));
    struct kvm_userspace_memory_region region = {
        .slot = 0,
        .guest_phys_addr = GUEST_ADDR,
        .memory_size = 0x1000,
        .userspace_addr = (uint64_t)(uintptr_t)mem,
    };
    if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region) < 0)
        return fail("KVM_SET_USER_MEMORY_REGION");

    int vcpu = ioctl(vm, KVM_CREATE_VCPU, 0);
    if (vcpu < 0)
        return fail("KVM_CREATE_VCPU");
    int run_size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
    if (run_size <= 0)
        return fail("KVM_GET_VCPU_MMAP_SIZE");
    struct kvm_run *run = mmap(NULL, (size_t)run_size, PROT_READ | PROT_WRITE,
                               MAP_SHARED, vcpu, 0);
    if (run == MAP_FAILED)
        return fail("mmap kvm_run");

    struct kvm_sregs sregs;
    if (ioctl(vcpu, KVM_GET_SREGS, &sregs) < 0)
        return fail("KVM_GET_SREGS");
    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    if (ioctl(vcpu, KVM_SET_SREGS, &sregs) < 0)
        return fail("KVM_SET_SREGS");
    struct kvm_regs regs;
    memset(&regs, 0, sizeof(regs));
    regs.rip = GUEST_ADDR;
    regs.rflags = 0x2;
    if (ioctl(vcpu, KVM_SET_REGS, &regs) < 0)
        return fail("KVM_SET_REGS");

    int saw_io = 0;
    for (int i = 0; i < 16; i++) {
        if (ioctl(vcpu, KVM_RUN, 0) < 0)
            return fail("KVM_RUN");
        switch (run->exit_reason) {
        case KVM_EXIT_IO: {
            uint8_t v = *((uint8_t *)run + run->io.data_offset);
            printf("QV-KVM-L2: exit IO port 0x%x value 0x%x\n", run->io.port, v);
            if (run->io.direction != KVM_EXIT_IO_OUT || run->io.port != 0x10 ||
                run->io.size != 1 || v != 0x42) {
                printf("QV-KVM-L2-FAIL: unexpected I/O exit\n");
                return 1;
            }
            saw_io = 1;
            break;
        }
        case KVM_EXIT_HLT:
            if (ioctl(vcpu, KVM_GET_REGS, &regs) < 0)
                return fail("KVM_GET_REGS");
            printf("QV-KVM-L2: exit HLT, RIP 0x%llx, BX 0x%llx\n",
                   (unsigned long long)regs.rip, (unsigned long long)regs.rbx);
            if (!saw_io || regs.rip != GUEST_ADDR + sizeof(code) ||
                (regs.rbx & 0xFFFF) != 0x1276) {
                printf("QV-KVM-L2-FAIL: unexpected state at HLT\n");
                return 1;
            }
            printf("QV-KVM-L2-PASS: KVM in QuantaVirt's Linux guest ran an L2 "
                   "(OUT, then HLT)\n");
            fflush(stdout);
            return 0;
        default:
            printf("QV-KVM-L2-FAIL: exit reason %u (hw reason 0x%llx)\n",
                   run->exit_reason,
                   (unsigned long long)run->fail_entry.hardware_entry_failure_reason);
            return 1;
        }
    }
    printf("QV-KVM-L2-FAIL: no HLT exit\n");
    return 1;
}
