/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 flattened device tree writer
 * File: hypervisor/arch/aarch64/vm/fdt.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * See fdt.h. Layout: header, an empty memory reservation map, the
 * structure block, the strings block. Big-endian throughout.
 * ===========================================================================
 */

#include "fdt.h"

#include <stddef.h>

#define RSVMAP_OFF FDT_HEADER_SIZE
#define STRUCT_OFF (FDT_HEADER_SIZE + 16U)

static uint32_t slen(const char *s) {
    uint32_t n = 0;
    while (s[n])
        n++;
    return n;
}

static int seq(const char *a, const char *b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void emit(fdt_t *f, const void *data, uint32_t len) {
    if (f->error || len > f->cap - f->off) {
        f->error = 1;
        return;
    }
    const uint8_t *d = data;
    for (uint32_t i = 0; i < len; i++)
        f->buf[f->off + i] = d[i];
    f->off += len;
    while (f->off & 3) { /* tokens are 4-byte aligned */
        if (f->off >= f->cap) {
            f->error = 1;
            return;
        }
        f->buf[f->off++] = 0;
    }
}

static void emit32(fdt_t *f, uint32_t v) {
    uint8_t b[4];
    put_be32(b, v);
    emit(f, b, 4);
}

/* Offset of name in the strings block, adding it if new. */
static uint32_t string_off(fdt_t *f, const char *name) {
    uint32_t n = slen(name);
    for (uint32_t i = 0; i < f->strings_len;) {
        uint32_t l = slen(&f->strings[i]);
        if (l == n && seq(&f->strings[i], name, n))
            return i;
        i += l + 1;
    }
    if (n + 1 > FDT_STRINGS_MAX - f->strings_len) {
        f->error = 1;
        return 0;
    }
    uint32_t at = f->strings_len;
    for (uint32_t i = 0; i <= n; i++)
        f->strings[at + i] = name[i];
    f->strings_len += n + 1;
    return at;
}

void fdt_begin(fdt_t *f, void *buf, uint32_t cap) {
    f->buf = buf;
    f->cap = cap;
    f->depth = 0;
    f->strings_len = 0;
    f->error = cap < STRUCT_OFF || !buf;
    f->off = STRUCT_OFF;
    if (!f->error) {
        for (uint32_t i = 0; i < STRUCT_OFF; i++)
            f->buf[i] = 0; /* header filled in by fdt_finish; empty rsvmap */
    }
}

void fdt_begin_node(fdt_t *f, const char *name) {
    emit32(f, FDT_BEGIN_NODE);
    emit(f, name, slen(name) + 1);
    f->depth++;
}

void fdt_end_node(fdt_t *f) {
    if (f->depth <= 0) {
        f->error = 1;
        return;
    }
    emit32(f, FDT_END_NODE);
    f->depth--;
}

void fdt_prop(fdt_t *f, const char *name, const void *data, uint32_t len) {
    uint32_t nameoff = string_off(f, name);
    emit32(f, FDT_PROP);
    emit32(f, len);
    emit32(f, nameoff);
    if (len) {
        emit(f, data, len);
    }
}

void fdt_prop_empty(fdt_t *f, const char *name) { fdt_prop(f, name, NULL, 0); }

void fdt_prop_u32(fdt_t *f, const char *name, uint32_t v) { fdt_prop_cells(f, name, &v, 1); }

void fdt_prop_cells(fdt_t *f, const char *name, const uint32_t *cells, uint32_t n) {
    uint8_t b[4 * 32];
    if (n > 32) {
        f->error = 1;
        return;
    }
    for (uint32_t i = 0; i < n; i++)
        put_be32(&b[i * 4], cells[i]);
    fdt_prop(f, name, b, n * 4);
}

void fdt_prop_str(fdt_t *f, const char *name, const char *s) {
    fdt_prop(f, name, s, slen(s) + 1);
}

void fdt_prop_strs(fdt_t *f, const char *name, const char *s, uint32_t len) {
    fdt_prop(f, name, s, len);
}

int fdt_finish(fdt_t *f) {
    if (f->depth != 0) {
        f->error = 1;
    }
    emit32(f, FDT_END);
    uint32_t struct_size = f->off - STRUCT_OFF;
    uint32_t strings_off = f->off;
    if (f->error || f->strings_len > f->cap - f->off) {
        return -1;
    }
    for (uint32_t i = 0; i < f->strings_len; i++)
        f->buf[strings_off + i] = (uint8_t)f->strings[i];
    uint32_t total = strings_off + f->strings_len;

    uint8_t *h = f->buf;
    put_be32(h + 0, FDT_MAGIC);
    put_be32(h + 4, total);
    put_be32(h + 8, STRUCT_OFF);  /* off_dt_struct */
    put_be32(h + 12, strings_off); /* off_dt_strings */
    put_be32(h + 16, RSVMAP_OFF); /* off_mem_rsvmap */
    put_be32(h + 20, 17);         /* version */
    put_be32(h + 24, 16);         /* last_comp_version */
    put_be32(h + 28, 0);          /* boot_cpuid_phys */
    put_be32(h + 32, f->strings_len);
    put_be32(h + 36, struct_size);
    return (int)total;
}

/* ===========================================================================
 * Reading back
 * ===========================================================================
 */

/* Length of the NUL-terminated string at p, or -1 if no NUL before end. */
static int64_t bounded_len(const uint8_t *p, const uint8_t *end) {
    const uint8_t *q = p;
    while (q < end && *q)
        q++;
    return q < end ? (int64_t)(q - p) : -1;
}

const void *fdt_get_prop(const void *blob, uint32_t size, const char *path,
                         const char *name, uint32_t *len) {
    const uint8_t *b = blob;
    if (!b || size < FDT_HEADER_SIZE || get_be32(b) != FDT_MAGIC || !path ||
        path[0] != '/' || !name) {
        return NULL;
    }
    uint32_t total = get_be32(b + 4);
    uint32_t off = get_be32(b + 8), str = get_be32(b + 12);
    uint32_t str_size = get_be32(b + 32), struct_size = get_be32(b + 36);
    if (total > size || off > total || struct_size > total - off || str > total ||
        str_size > total - str || (off & 3)) {
        return NULL;
    }
    uint32_t end = off + struct_size;
    const uint8_t *strings_end = b + str + str_size;

    /* Walk, matching path components depth by depth. */
    const char *want = path + 1; /* the next component to match */
    int depth = 0, matched = 0;  /* matched: depth of the deepest match */
    while (end - off >= 4) {
        uint32_t tok = get_be32(b + off);
        off += 4;
        if (tok == FDT_BEGIN_NODE) {
            const char *nm = (const char *)b + off;
            int64_t l = bounded_len(b + off, b + end);
            if (l < 0)
                return NULL;
            uint32_t adv = ((uint32_t)l + 4) & ~3u;
            if (adv > end - off)
                return NULL;
            off += adv;
            depth++;
            if (depth == 1) {
                matched = 1; /* the root */
            } else if (matched == depth - 1 && *want) {
                uint32_t cl = 0;
                while (want[cl] && want[cl] != '/')
                    cl++;
                if (cl == (uint32_t)l && seq(nm, want, cl)) {
                    matched = depth;
                    want += cl + (want[cl] == '/');
                }
            }
        } else if (tok == FDT_END_NODE) {
            if (depth == 0)
                return NULL;
            if (matched == depth && depth > 1) {
                return NULL; /* left the node the path names */
            }
            depth--;
        } else if (tok == FDT_PROP) {
            if (end - off < 8)
                return NULL;
            uint32_t plen = get_be32(b + off), noff = get_be32(b + off + 4);
            if (plen > end - off - 8)
                return NULL;
            const uint8_t *data = b + off + 8;
            off += 8 + ((plen + 3) & ~3u);
            if (off > end)
                off = end;
            if (matched == depth && !*want && noff < str_size) {
                const uint8_t *pn = b + str + noff;
                int64_t pl = bounded_len(pn, strings_end);
                uint32_t nl = slen(name);
                if (pl == (int64_t)nl && seq((const char *)pn, name, nl)) {
                    if (len)
                        *len = plen;
                    return data;
                }
            }
        } else if (tok == FDT_END) {
            break;
        } else if (tok != 4 /* FDT_NOP */) {
            return NULL;
        }
    }
    return NULL;
}

/* ===========================================================================
 * The tree for a Linux guest
 * ===========================================================================
 */

#define PHANDLE_GIC 1
#define PHANDLE_CLK 2

static void reg2(fdt_t *f, const char *name, uint64_t a, uint64_t s) {
    uint32_t c[4] = {(uint32_t)(a >> 32), (uint32_t)a, (uint32_t)(s >> 32), (uint32_t)s};
    fdt_prop_cells(f, name, c, 4);
}

static void hex_name(char *out, const char *prefix, uint64_t v) {
    uint32_t i = 0;
    while (prefix[i]) {
        out[i] = prefix[i];
        i++;
    }
    out[i++] = '@';
    int started = 0;
    for (int s = 60; s >= 0; s -= 4) {
        uint32_t d = (uint32_t)(v >> s) & 0xF;
        if (d || started || s == 0) {
            out[i++] = "0123456789abcdef"[d];
            started = 1;
        }
    }
    out[i] = 0;
}

int vm_fdt_virt(void *buf, uint32_t cap, const vm_fdt_cfg_t *c) {
    fdt_t *f;
    static fdt_t fdt; /* the strings buffer is too big for a hypervisor stack */
    char name[40];

    if (!c || c->nr_cpus == 0 || c->nr_cpus > 255) {
        return -1;
    }
    f = &fdt;
    fdt_begin(f, buf, cap);

    fdt_begin_node(f, "");
    fdt_prop_u32(f, "#address-cells", 2);
    fdt_prop_u32(f, "#size-cells", 2);
    fdt_prop_str(f, "compatible", "linux,dummy-virt");
    fdt_prop_str(f, "model", "QuantaVirt AArch64 VM");
    fdt_prop_u32(f, "interrupt-parent", PHANDLE_GIC);

    hex_name(name, "/pl011", c->uart_base);
    fdt_begin_node(f, "chosen");
    if (c->bootargs) {
        fdt_prop_str(f, "bootargs", c->bootargs);
    }
    fdt_prop_str(f, "stdout-path", name);
    fdt_end_node(f);

    hex_name(name, "memory", c->mem_base);
    fdt_begin_node(f, name);
    fdt_prop_str(f, "device_type", "memory");
    reg2(f, "reg", c->mem_base, c->mem_size);
    fdt_end_node(f);

    fdt_begin_node(f, "cpus");
    fdt_prop_u32(f, "#address-cells", 1);
    fdt_prop_u32(f, "#size-cells", 0);
    for (uint32_t i = 0; i < c->nr_cpus; i++) {
        hex_name(name, "cpu", i);
        fdt_begin_node(f, name);
        fdt_prop_str(f, "device_type", "cpu");
        fdt_prop_str(f, "compatible", "arm,armv8");
        fdt_prop_u32(f, "reg", i); /* MPIDR Aff0 = vCPU id */
        fdt_prop_str(f, "enable-method", "psci");
        fdt_end_node(f);
    }
    fdt_end_node(f);

    static const char psci_compat[] = "arm,psci-1.0\0arm,psci-0.2";
    fdt_begin_node(f, "psci");
    fdt_prop_strs(f, "compatible", psci_compat, sizeof(psci_compat));
    fdt_prop_str(f, "method", "hvc");
    fdt_end_node(f);

    hex_name(name, "intc", c->gicd_base);
    fdt_begin_node(f, name);
    fdt_prop_str(f, "compatible", "arm,gic-v3");
    fdt_prop_u32(f, "#interrupt-cells", 3);
    fdt_prop_empty(f, "interrupt-controller");
    {
        uint64_t gs = (uint64_t)c->nr_cpus * 0x20000;
        uint32_t r[8] = {(uint32_t)(c->gicd_base >> 32), (uint32_t)c->gicd_base, 0, 0x10000,
                         (uint32_t)(c->gicr_base >> 32), (uint32_t)c->gicr_base,
                         (uint32_t)(gs >> 32), (uint32_t)gs};
        fdt_prop_cells(f, "reg", r, 8);
    }
    fdt_prop_u32(f, "phandle", PHANDLE_GIC);
    fdt_end_node(f);

    /* Secure, non-secure physical, virtual, hypervisor timer PPIs */
    static const uint32_t timer_irqs[12] = {1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4};
    fdt_begin_node(f, "timer");
    fdt_prop_str(f, "compatible", "arm,armv8-timer");
    fdt_prop_cells(f, "interrupts", timer_irqs, 12);
    fdt_prop_empty(f, "always-on");
    fdt_end_node(f);

    fdt_begin_node(f, "apb-pclk");
    fdt_prop_str(f, "compatible", "fixed-clock");
    fdt_prop_u32(f, "#clock-cells", 0);
    fdt_prop_u32(f, "clock-frequency", 24000000);
    fdt_prop_str(f, "clock-output-names", "clk24mhz");
    fdt_prop_u32(f, "phandle", PHANDLE_CLK);
    fdt_end_node(f);

    static const char uart_compat[] = "arm,pl011\0arm,primecell";
    static const char uart_clks[] = "uartclk\0apb_pclk";
    hex_name(name, "pl011", c->uart_base);
    fdt_begin_node(f, name);
    fdt_prop_strs(f, "compatible", uart_compat, sizeof(uart_compat));
    reg2(f, "reg", c->uart_base, 0x1000);
    {
        uint32_t irq[3] = {0, c->uart_spi, 4};
        uint32_t clks[2] = {PHANDLE_CLK, PHANDLE_CLK};
        fdt_prop_cells(f, "interrupts", irq, 3);
        fdt_prop_cells(f, "clocks", clks, 2);
    }
    fdt_prop_strs(f, "clock-names", uart_clks, sizeof(uart_clks));
    fdt_end_node(f);

    fdt_end_node(f); /* root */
    return fdt_finish(f);
}
