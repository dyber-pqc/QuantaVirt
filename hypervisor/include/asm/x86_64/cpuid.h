/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - x86_64 CPUID Intrinsics
 *
 * Copyright (c) 2024 Dyber, Inc.
 */

#ifndef QUANTAVIRT_ASM_X86_64_CPUID_H
#define QUANTAVIRT_ASM_X86_64_CPUID_H

#include <quantavirt/types.h>

/**
 * cpuid_count - Execute CPUID with leaf and sub-leaf
 * @leaf:    EAX input (CPUID leaf)
 * @subleaf: ECX input (CPUID sub-leaf)
 * @eax:     pointer to store EAX output
 * @ebx:     pointer to store EBX output
 * @ecx:     pointer to store ECX output
 * @edx:     pointer to store EDX output
 */
static inline void cpuid_count(uint32_t leaf, uint32_t subleaf,
                                uint32_t *eax, uint32_t *ebx,
                                uint32_t *ecx, uint32_t *edx)
{
    __asm__ __volatile__("cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "0"(leaf), "2"(subleaf));
}

/**
 * cpuid - Execute CPUID with leaf only (sub-leaf = 0)
 */
static inline void cpuid(uint32_t leaf,
                          uint32_t *eax, uint32_t *ebx,
                          uint32_t *ecx, uint32_t *edx)
{
    cpuid_count(leaf, 0, eax, ebx, ecx, edx);
}

#endif /* QUANTAVIRT_ASM_X86_64_CPUID_H */
