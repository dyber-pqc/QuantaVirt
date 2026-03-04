/* ===========================================================================
 * QuantaVirt Hypervisor - Build Configuration
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Compile-time feature flags and architecture selection.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_CONFIG_H
#define QUANTAVIRT_CONFIG_H

/* ===========================================================================
 * Architecture Selection
 * ===========================================================================
 */

#if defined(__x86_64__) || defined(_M_X64)
#define CONFIG_ARCH_X86_64      1
#define CONFIG_ARCH_NAME        "x86_64"
#elif defined(__aarch64__) || defined(_M_ARM64)
#define CONFIG_ARCH_AARCH64     1
#define CONFIG_ARCH_NAME        "aarch64"
#else
#error "Unsupported architecture"
#endif

/* ===========================================================================
 * Virtualization Backend Selection
 * ===========================================================================
 */

#ifdef CONFIG_ARCH_X86_64
#ifndef CONFIG_NO_VMX
#define CONFIG_VMX              1   /* Intel VT-x support */
#endif
#ifndef CONFIG_NO_SVM
#define CONFIG_SVM              1   /* AMD SVM support */
#endif
#endif /* CONFIG_ARCH_X86_64 */

#ifdef CONFIG_ARCH_AARCH64
#ifndef CONFIG_NO_VHE
#define CONFIG_VHE              1   /* ARM VHE (EL2) support */
#endif
#endif /* CONFIG_ARCH_AARCH64 */

/* ===========================================================================
 * Feature Flags
 * ===========================================================================
 */

/* Memory management features */
#ifndef CONFIG_NO_SLAB
#define CONFIG_SLAB             1   /* Slab allocator */
#endif

#ifndef CONFIG_NO_BALLOON
#define CONFIG_BALLOON          1   /* Memory ballooning */
#endif

#ifndef CONFIG_NO_KSM
#define CONFIG_KSM              1   /* Kernel same-page merging */
#endif

/* Scheduler features */
#ifndef CONFIG_NO_SMP
#define CONFIG_SMP              1   /* Symmetric multi-processing */
#endif

#ifndef CONFIG_NO_NUMA
#define CONFIG_NUMA             1   /* NUMA awareness */
#endif

/* I/O features */
#ifndef CONFIG_NO_IOMMU
#define CONFIG_IOMMU            1   /* IOMMU (VT-d / AMD-Vi) */
#endif

#ifndef CONFIG_NO_PCI
#define CONFIG_PCI              1   /* PCI bus emulation */
#endif

#ifndef CONFIG_NO_VIRTIO
#define CONFIG_VIRTIO           1   /* VirtIO devices */
#endif

/* Security features */
#ifndef CONFIG_NO_PQC
#define CONFIG_PQC              1   /* Post-quantum cryptography */
#endif

/* Debug features */
#ifndef CONFIG_NO_DEBUG
#define CONFIG_DEBUG            1   /* Debug assertions and logging */
#endif

#ifndef CONFIG_NO_TRACE
#define CONFIG_TRACE            1   /* Trace-level logging */
#endif

/* ===========================================================================
 * Limits and Defaults
 * ===========================================================================
 */

#define CONFIG_MAX_VMS              64
#define CONFIG_MAX_VCPUS_PER_VM     256
#define CONFIG_MAX_PCPUS            256
#define CONFIG_MAX_MEMORY_SLOTS     128
#define CONFIG_MAX_IRQ_ROUTES       1024

#define CONFIG_DEFAULT_PAGE_SIZE    4096
#define CONFIG_DEFAULT_STACK_SIZE   (16 * 1024)

/* ===========================================================================
 * Architecture-Specific Includes
 * ===========================================================================
 */

#ifdef CONFIG_ARCH_X86_64
#include <asm/x86_64/cpu.h>
#endif

#ifdef CONFIG_ARCH_AARCH64
#include <asm/aarch64/cpu.h>
#endif

#endif /* QUANTAVIRT_CONFIG_H */
