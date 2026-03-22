/* ===========================================================================
 * QuantaVirt Hypervisor - VM State Serialization for Migration
 * File: migration/vm_state_serialize.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Serializes and deserializes full VM state for live migration. The state
 * includes:
 * - vCPU registers (general, segment, control, MSRs)
 * - VMCS/VMCB fields (architecture-specific virtualization state)
 * - Device state (PCI config, VirtIO queues, serial ports)
 * - Interrupt controller state (LAPIC, IOAPIC, PIC)
 * - Memory layout (GPA regions, not the actual memory data)
 *
 * The serialization format is versioned and uses a TLV (Type-Length-Value)
 * encoding for forward compatibility.
 */

#ifndef QUANTAVIRT_MIGRATION_VM_STATE_SERIALIZE_H
#define QUANTAVIRT_MIGRATION_VM_STATE_SERIALIZE_H

#include <stdint.h>

/* ===========================================================================
 * Format Constants
 * ===========================================================================
 */

#define VM_STATE_MAGIC          0x51565354  /* "QVST" */
#define VM_STATE_VERSION        1

/* Section types (TLV) */
#define VM_STATE_SECTION_VCPU_REGS      0x0001
#define VM_STATE_SECTION_VCPU_SREGS     0x0002
#define VM_STATE_SECTION_VCPU_MSRS      0x0003
#define VM_STATE_SECTION_VMCS           0x0004
#define VM_STATE_SECTION_VMCB           0x0005
#define VM_STATE_SECTION_LAPIC          0x0006
#define VM_STATE_SECTION_IOAPIC         0x0007
#define VM_STATE_SECTION_PIC            0x0008
#define VM_STATE_SECTION_PCI_CONFIG     0x0009
#define VM_STATE_SECTION_VIRTIO_BLK     0x000A
#define VM_STATE_SECTION_VIRTIO_NET     0x000B
#define VM_STATE_SECTION_VIRTIO_CON     0x000C
#define VM_STATE_SECTION_SERIAL         0x000D
#define VM_STATE_SECTION_MEMORY_MAP     0x000E
#define VM_STATE_SECTION_TIMER          0x000F
#define VM_STATE_SECTION_END            0xFFFF

/* Maximum sections in a serialized state */
#define VM_STATE_MAX_SECTIONS   64
#define VM_STATE_MAX_VCPUS      256

/* ===========================================================================
 * Serialized Data Structures
 * ===========================================================================
 */

/* File header */
typedef struct __attribute__((packed)) {
    uint32_t    magic;          /* VM_STATE_MAGIC */
    uint32_t    version;        /* VM_STATE_VERSION */
    uint32_t    num_vcpus;      /* Number of vCPUs */
    uint32_t    num_sections;   /* Number of sections */
    uint64_t    total_size;     /* Total size in bytes */
    uint32_t    checksum;       /* CRC32 of all section data */
    uint32_t    arch;           /* 0=x86_64, 1=aarch64 */
    uint64_t    reserved[4];
} vm_state_header_t;

/* Section header (TLV) */
typedef struct __attribute__((packed)) {
    uint16_t    type;           /* Section type (VM_STATE_SECTION_*) */
    uint16_t    vcpu_id;        /* vCPU ID (0 for global sections) */
    uint32_t    length;         /* Payload length in bytes */
} vm_state_section_header_t;

/* vCPU general-purpose registers */
typedef struct __attribute__((packed)) {
    uint64_t    rax, rbx, rcx, rdx;
    uint64_t    rsi, rdi, rbp, rsp;
    uint64_t    r8, r9, r10, r11;
    uint64_t    r12, r13, r14, r15;
    uint64_t    rip, rflags;
} vm_state_gp_regs_t;

/* vCPU segment register */
typedef struct __attribute__((packed)) {
    uint64_t    base;
    uint32_t    limit;
    uint16_t    selector;
    uint8_t     type;
    uint8_t     present;
    uint8_t     dpl;
    uint8_t     db;
    uint8_t     s;
    uint8_t     l;
    uint8_t     g;
    uint8_t     avl;
    uint8_t     reserved[2];
} vm_state_segment_t;

/* vCPU system registers */
typedef struct __attribute__((packed)) {
    vm_state_segment_t cs, ds, es, fs, gs, ss;
    vm_state_segment_t tr, ldtr;
    uint64_t    cr0, cr2, cr3, cr4;
    uint64_t    efer;
    uint64_t    dr0, dr1, dr2, dr3, dr6, dr7;
    uint64_t    gdtr_base;
    uint32_t    gdtr_limit;
    uint64_t    idtr_base;
    uint32_t    idtr_limit;
    uint64_t    reserved[4];
} vm_state_sys_regs_t;

/* Memory region descriptor */
typedef struct __attribute__((packed)) {
    uint64_t    gpa_start;      /* Guest physical address start */
    uint64_t    size;           /* Region size in bytes */
    uint32_t    flags;          /* Region flags */
    uint32_t    reserved;
} vm_state_mem_region_t;

/* Serialization buffer */
typedef struct {
    uint8_t    *data;
    uint32_t    len;
    uint32_t    capacity;
} vm_state_buffer_t;

/* ===========================================================================
 * API
 * ===========================================================================
 */

/* Initialize a serialization buffer */
int vm_state_buffer_init(vm_state_buffer_t *buf, uint32_t initial_capacity);

/* Free a serialization buffer */
void vm_state_buffer_free(vm_state_buffer_t *buf);

/* Serialize a complete VM state into the buffer */
int vm_serialize_state(vm_state_buffer_t *buf, uint32_t num_vcpus,
                       uint32_t arch);

/* Add a section to the serialized state */
int vm_state_add_section(vm_state_buffer_t *buf, uint16_t type,
                         uint16_t vcpu_id, const void *data, uint32_t len);

/* Add vCPU register state */
int vm_state_add_vcpu_regs(vm_state_buffer_t *buf, uint16_t vcpu_id,
                           const vm_state_gp_regs_t *regs);

/* Add vCPU system register state */
int vm_state_add_vcpu_sregs(vm_state_buffer_t *buf, uint16_t vcpu_id,
                            const vm_state_sys_regs_t *sregs);

/* Add memory map */
int vm_state_add_memory_map(vm_state_buffer_t *buf,
                            const vm_state_mem_region_t *regions,
                            uint32_t num_regions);

/* Finalize the serialized state (write header, compute checksum) */
int vm_state_finalize(vm_state_buffer_t *buf);

/* Deserialize: parse header from buffer */
int vm_state_parse_header(const uint8_t *data, uint32_t len,
                          vm_state_header_t *header);

/* Deserialize: iterate sections */
int vm_state_next_section(const uint8_t *data, uint32_t len,
                          uint32_t *offset,
                          vm_state_section_header_t *section,
                          const uint8_t **payload);

/* Validate checksum of serialized state */
int vm_state_validate(const uint8_t *data, uint32_t len);

#endif /* QUANTAVIRT_MIGRATION_VM_STATE_SERIALIZE_H */
