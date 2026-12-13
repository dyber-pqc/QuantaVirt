/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 flattened device tree writer
 * File: hypervisor/arch/aarch64/vm/fdt.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Writes a device tree blob (DTB, version 17) for a guest: fdt_* build one
 * node by node; vm_fdt_virt() writes the tree a Linux guest of a VM needs
 * (QEMU virt's layout: GICv3, PL011, PSCI by HVC, the generic timer).
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_FDT_H
#define QUANTAVIRT_AARCH64_FDT_H

#include <stdint.h>

#define FDT_MAGIC 0xD00DFEEDU
#define FDT_BEGIN_NODE 1U
#define FDT_END_NODE 2U
#define FDT_PROP 3U
#define FDT_END 9U
#define FDT_HEADER_SIZE 40U
#define FDT_STRINGS_MAX 1024U

typedef struct {
    uint8_t *buf;
    uint32_t cap;
    uint32_t off; /* end of the structure block so far */
    int depth;
    int error;    /* overflow, or nodes not balanced */
    char strings[FDT_STRINGS_MAX];
    uint32_t strings_len;
} fdt_t;

void fdt_begin(fdt_t *f, void *buf, uint32_t cap);
void fdt_begin_node(fdt_t *f, const char *name);
void fdt_end_node(fdt_t *f);
void fdt_prop(fdt_t *f, const char *name, const void *data, uint32_t len);
void fdt_prop_empty(fdt_t *f, const char *name);
void fdt_prop_u32(fdt_t *f, const char *name, uint32_t v);
void fdt_prop_cells(fdt_t *f, const char *name, const uint32_t *cells, uint32_t n);
void fdt_prop_str(fdt_t *f, const char *name, const char *s);
/* A string list: strings separated by '\0', len bytes in all. */
void fdt_prop_strs(fdt_t *f, const char *name, const char *s, uint32_t len);
/* Finish: the blob's total size, or -1 (overflow, unbalanced nodes). */
int fdt_finish(fdt_t *f);

/* Read back: the property of the node at path ("/", "/chosen",
 * "/cpus/cpu@1") in the blob of size bytes, or NULL. Every offset in the
 * blob is checked against size: it may be any bytes at all. */
const void *fdt_get_prop(const void *blob, uint32_t size, const char *path,
                         const char *name, uint32_t *len);

typedef struct {
    uint32_t nr_cpus;
    uint64_t mem_base, mem_size;
    uint64_t gicd_base, gicr_base; /* GICR: 0x20000 a vCPU */
    uint64_t uart_base;
    uint32_t uart_spi; /* SPI number (INTID - 32) */
    const char *bootargs;
} vm_fdt_cfg_t;

/* The tree for a Linux guest. Returns the size, or -1. */
int vm_fdt_virt(void *buf, uint32_t cap, const vm_fdt_cfg_t *cfg);

#endif /* QUANTAVIRT_AARCH64_FDT_H */
