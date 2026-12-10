/* ===========================================================================
 * QuantaVirt Hypervisor - Debug Monitor Interface
 * File: boot/common/debug_monitor.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Simple command-line debug console on COM2 for vCPU inspection.
 *
 * Commands:
 *   regs           - Dump vCPU registers (RAX-R15, RIP, RFLAGS, CRs, EFER)
 *   mem <addr> [n] - Hex dump of guest memory (default 64 bytes)
 *   vmcb           - Dump key VMCB control and state fields
 *   exits          - Show VM exit statistics
 *   help           - List available commands
 *
 * SECURITY: unauthenticated, and it can read any guest memory. It is
 * compiled in only with QV_DEBUG_MONITOR_BUILD (Debug builds or
 * -DQV_DEBUG_MONITOR=ON, see boot/CMakeLists.txt) and then runs only when
 * the hypervisor command line has debug_monitor=1.
 *
 * QEMU usage (two serial ports, kernel booted with debug_monitor=1):
 *   qemu-system-x86_64 ... -serial stdio -serial telnet:127.0.0.1:4444,server,nowait
 *   Then: telnet 127.0.0.1 4444
 * ===========================================================================
 */

#include <boot/debug_monitor.h>
#include <boot/print.h>
#include <boot/svm.h>
#include <boot/npt.h>
#include <boot/vmexit.h>
#include <boot/types.h>
#include <boot/string.h>

/* True if @cmdline has @token as a whole space-separated word. */
static bool cmdline_has_token(const char *cmdline, const char *token)
{
    size_t tlen = strlen(token);
    const char *p = cmdline;

    if (!cmdline)
        return false;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if ((size_t)(p - start) == tlen && strncmp(start, token, tlen) == 0)
            return true;
    }
    return false;
}

#ifdef QV_DEBUG_MONITOR_BUILD

/* ===========================================================================
 * COM2 Output Helpers
 * ===========================================================================
 */

static void mon_putc(char c)
{
    serial_putchar(COM2_PORT, c);
}

static void mon_puts(const char *s)
{
    while (*s) {
        if (*s == '\n')
            mon_putc('\r');
        mon_putc(*s++);
    }
}

/* Simple hex/decimal output for monitor */
static void mon_put_hex(uint64_t val, int width)
{
    const char *hex = "0123456789abcdef";
    char buf[17];
    int i = 0;

    if (val == 0) {
        buf[i++] = '0';
    } else {
        while (val > 0) {
            buf[i++] = hex[val & 0xF];
            val >>= 4;
        }
    }

    /* Zero-pad to width */
    while (i < width)
        buf[i++] = '0';

    /* Print reversed */
    while (i > 0)
        mon_putc(buf[--i]);
}

static void mon_put_dec(uint64_t val)
{
    char buf[21];
    int i = 0;

    if (val == 0) {
        mon_putc('0');
        return;
    }

    while (val > 0) {
        buf[i++] = '0' + (val % 10);
        val /= 10;
    }

    while (i > 0)
        mon_putc(buf[--i]);
}

/* ===========================================================================
 * Command Buffer
 * ===========================================================================
 */

#define CMD_BUF_SIZE 128
static char g_cmdbuf[CMD_BUF_SIZE];
static int  g_cmdpos = 0;
static bool g_initialized = false;

/* ===========================================================================
 * Hex Parser
 * ===========================================================================
 */

static uint64_t parse_hex(const char *s)
{
    uint64_t val = 0;

    /* Skip optional 0x prefix */
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        s += 2;

    while (*s) {
        char c = *s++;
        if (c >= '0' && c <= '9')
            val = (val << 4) | (c - '0');
        else if (c >= 'a' && c <= 'f')
            val = (val << 4) | (c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            val = (val << 4) | (c - 'A' + 10);
        else
            break;
    }

    return val;
}

/* ===========================================================================
 * Token Helper
 * ===========================================================================
 */

static const char *skip_spaces(const char *s)
{
    while (*s == ' ' || *s == '\t')
        s++;
    return s;
}

static const char *next_token(const char *s)
{
    /* Skip current token */
    while (*s && *s != ' ' && *s != '\t')
        s++;
    /* Skip spaces */
    return skip_spaces(s);
}

/* ===========================================================================
 * Command Handlers
 * ===========================================================================
 */

static void cmd_regs(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;

    mon_puts("\n=== vCPU Registers ===\n");

    mon_puts("  RAX="); mon_put_hex(vmcb->state.rax, 16);
    mon_puts("  RBX="); mon_put_hex(vcpu->rbx, 16);
    mon_puts("\n");
    mon_puts("  RCX="); mon_put_hex(vcpu->rcx, 16);
    mon_puts("  RDX="); mon_put_hex(vcpu->rdx, 16);
    mon_puts("\n");
    mon_puts("  RSI="); mon_put_hex(vcpu->rsi, 16);
    mon_puts("  RDI="); mon_put_hex(vcpu->rdi, 16);
    mon_puts("\n");
    mon_puts("  RBP="); mon_put_hex(vcpu->rbp, 16);
    mon_puts("  RSP="); mon_put_hex(vmcb->state.rsp, 16);
    mon_puts("\n");
    mon_puts("  R8 ="); mon_put_hex(vcpu->r8, 16);
    mon_puts("  R9 ="); mon_put_hex(vcpu->r9, 16);
    mon_puts("\n");
    mon_puts("  R10="); mon_put_hex(vcpu->r10, 16);
    mon_puts("  R11="); mon_put_hex(vcpu->r11, 16);
    mon_puts("\n");
    mon_puts("  R12="); mon_put_hex(vcpu->r12, 16);
    mon_puts("  R13="); mon_put_hex(vcpu->r13, 16);
    mon_puts("\n");
    mon_puts("  R14="); mon_put_hex(vcpu->r14, 16);
    mon_puts("  R15="); mon_put_hex(vcpu->r15, 16);
    mon_puts("\n");

    mon_puts("\n  RIP="); mon_put_hex(vmcb->state.rip, 16);
    mon_puts("  RFLAGS="); mon_put_hex(vmcb->state.rflags, 16);
    mon_puts("\n");

    mon_puts("  CR0="); mon_put_hex(vmcb->state.cr0, 16);
    mon_puts("  CR3="); mon_put_hex(vmcb->state.cr3, 16);
    mon_puts("\n");
    mon_puts("  CR4="); mon_put_hex(vmcb->state.cr4, 16);
    mon_puts("  EFER="); mon_put_hex(vmcb->state.efer, 16);
    mon_puts("\n");

    mon_puts("  CS="); mon_put_hex(vmcb->state.cs.selector, 4);
    mon_puts("  SS="); mon_put_hex(vmcb->state.ss.selector, 4);
    mon_puts("  DS="); mon_put_hex(vmcb->state.ds.selector, 4);
    mon_puts("  ES="); mon_put_hex(vmcb->state.es.selector, 4);
    mon_puts("\n");
}

static void cmd_mem(svm_vcpu_t *vcpu, uint64_t addr, uint32_t len)
{
    const char *hex = "0123456789abcdef";

    /* Clamp length */
    if (len == 0) len = 64;
    if (len > 512) len = 512;

    /* Get guest memory base */
    uint8_t *guest_mem = NULL;
    uint64_t mem_size = 0;

    if (vcpu->npt && vcpu->use_npt) {
        guest_mem = (uint8_t *)(uintptr_t)vcpu->npt->guest_memory_base;
        mem_size = vcpu->npt->guest_memory_size;
    }

    if (!guest_mem) {
        /* No NPT: GPA == HPA for simple flat guests */
        guest_mem = (uint8_t *)0;
        mem_size = 128 * 1024 * 1024;  /* 128MB default */
    }

    if (addr + len > mem_size) {
        mon_puts("  Error: address out of guest memory range\n");
        return;
    }

    mon_puts("\n");
    uint8_t *ptr = guest_mem + addr;

    for (uint32_t i = 0; i < len; i += 16) {
        /* Address */
        mon_put_hex(addr + i, 8);
        mon_puts(": ");

        /* Hex bytes */
        for (int j = 0; j < 16 && (i + j) < len; j++) {
            uint8_t b = ptr[i + j];
            mon_putc(hex[(b >> 4) & 0xF]);
            mon_putc(hex[b & 0xF]);
            mon_putc(' ');
            if (j == 7)
                mon_putc(' ');
        }

        /* ASCII */
        mon_puts(" |");
        for (int j = 0; j < 16 && (i + j) < len; j++) {
            uint8_t b = ptr[i + j];
            mon_putc((b >= 0x20 && b < 0x7F) ? (char)b : '.');
        }
        mon_puts("|\n");
    }
}

static void cmd_vmcb(svm_vcpu_t *vcpu)
{
    vmcb_t *vmcb = vcpu->vmcb;

    mon_puts("\n=== VMCB State ===\n");

    mon_puts("  vCPU ID:     "); mon_put_dec(vcpu->vcpu_id); mon_puts("\n");
    mon_puts("  ASID:        "); mon_put_dec(vcpu->asid); mon_puts("\n");
    mon_puts("  VMCB PA:     0x"); mon_put_hex(vcpu->vmcb_pa, 16); mon_puts("\n");
    mon_puts("  NPT:         ");
    mon_puts(vcpu->use_npt ? "enabled" : "disabled");
    mon_puts("\n");

    mon_puts("\n  --- Control Area ---\n");
    mon_puts("  intercept_cr:  0x"); mon_put_hex(vmcb->control.intercept_cr, 8); mon_puts("\n");
    mon_puts("  intercept_dr:  0x"); mon_put_hex(vmcb->control.intercept_dr, 8); mon_puts("\n");
    mon_puts("  intercept_exc: 0x"); mon_put_hex(vmcb->control.intercept_exceptions, 8); mon_puts("\n");
    mon_puts("  intercept_1:   0x"); mon_put_hex(vmcb->control.intercept_misc1, 8); mon_puts("\n");
    mon_puts("  intercept_2:   0x"); mon_put_hex(vmcb->control.intercept_misc2, 8); mon_puts("\n");
    mon_puts("  exit_code:     0x"); mon_put_hex(vmcb->control.exit_code, 16); mon_puts("\n");
    mon_puts("  exit_info1:    0x"); mon_put_hex(vmcb->control.exit_info_1, 16); mon_puts("\n");
    mon_puts("  exit_info2:    0x"); mon_put_hex(vmcb->control.exit_info_2, 16); mon_puts("\n");
    mon_puts("  event_inj:     0x"); mon_put_hex(vmcb->control.event_inj, 16); mon_puts("\n");

    if (vcpu->use_npt) {
        mon_puts("  n_cr3:         0x"); mon_put_hex(vmcb->control.n_cr3, 16); mon_puts("\n");
    }

    mon_puts("\n  --- State Save ---\n");
    mon_puts("  CPL:           "); mon_put_dec(vmcb->state.cpl); mon_puts("\n");
    mon_puts("  STAR:          0x"); mon_put_hex(vmcb->state.star, 16); mon_puts("\n");
    mon_puts("  LSTAR:         0x"); mon_put_hex(vmcb->state.lstar, 16); mon_puts("\n");
    mon_puts("  SFMASK:        0x"); mon_put_hex(vmcb->state.sfmask, 16); mon_puts("\n");
}

static void cmd_exits(void)
{
    extern const vmexit_stats_t *vmexit_get_stats(void);
    const vmexit_stats_t *stats = vmexit_get_stats();

    mon_puts("\n=== VM Exit Statistics ===\n");
    mon_puts("  Total:       "); mon_put_dec(stats->total_exits);    mon_puts("\n");
    mon_puts("  HLT:         "); mon_put_dec(stats->hlt_exits);      mon_puts("\n");
    mon_puts("  CPUID:       "); mon_put_dec(stats->cpuid_exits);     mon_puts("\n");
    mon_puts("  I/O:         "); mon_put_dec(stats->ioio_exits);       mon_puts("\n");
    mon_puts("  MSR:         "); mon_put_dec(stats->msr_exits);       mon_puts("\n");
    mon_puts("  VMMCALL:     "); mon_put_dec(stats->vmmcall_exits);   mon_puts("\n");
    mon_puts("  CR access:   "); mon_put_dec(stats->cr_exits);        mon_puts("\n");
    mon_puts("  Exceptions:  "); mon_put_dec(stats->exception_exits); mon_puts("\n");
    mon_puts("  NPF:         "); mon_put_dec(stats->npf_exits);       mon_puts("\n");
    mon_puts("  Unhandled:   "); mon_put_dec(stats->unhandled_exits);  mon_puts("\n");
}

static void cmd_help(void)
{
    mon_puts("\n=== QuantaVirt Debug Monitor ===\n");
    mon_puts("Commands:\n");
    mon_puts("  regs           - Dump vCPU registers\n");
    mon_puts("  mem <addr> [n] - Hex dump guest memory (addr in hex, n bytes)\n");
    mon_puts("  vmcb           - Dump VMCB control/state\n");
    mon_puts("  exits          - Show VM exit statistics\n");
    mon_puts("  help           - This help message\n");
}

/* ===========================================================================
 * Command Parser
 * ===========================================================================
 */

static void parse_command(svm_vcpu_t *vcpu, const char *cmd)
{
    cmd = skip_spaces(cmd);

    if (*cmd == '\0')
        return;

    if (memcmp(cmd, "regs", 4) == 0 && (cmd[4] == '\0' || cmd[4] == ' ')) {
        cmd_regs(vcpu);
    } else if (memcmp(cmd, "mem", 3) == 0 && (cmd[3] == '\0' || cmd[3] == ' ')) {
        const char *arg = next_token(cmd);
        if (*arg == '\0') {
            mon_puts("  Usage: mem <addr> [len]\n");
            return;
        }
        uint64_t addr = parse_hex(arg);
        const char *arg2 = next_token(arg);
        uint32_t len = (*arg2 != '\0') ? (uint32_t)parse_hex(arg2) : 64;
        cmd_mem(vcpu, addr, len);
    } else if (memcmp(cmd, "vmcb", 4) == 0) {
        cmd_vmcb(vcpu);
    } else if (memcmp(cmd, "exits", 5) == 0) {
        cmd_exits();
    } else if (memcmp(cmd, "help", 4) == 0 || cmd[0] == '?') {
        cmd_help();
    } else {
        mon_puts("  Unknown command. Type 'help' for list.\n");
    }
}

#endif /* QV_DEBUG_MONITOR_BUILD */

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

void debug_monitor_init(const char *cmdline)
{
    bool requested = cmdline_has_token(cmdline, "debug_monitor=1");

#ifdef QV_DEBUG_MONITOR_BUILD
    if (!requested) {
        kprintf("[DEBUG] COM2 debug monitor disabled (enable with debug_monitor=1)\n");
        return;
    }

    /* Initialize COM2 */
    serial_init(COM2_PORT, SERIAL_BAUD_115200);
    g_initialized = true;
    kprintf("[DEBUG] COM2 debug monitor enabled (debug_monitor=1): "
            "unauthenticated vCPU register and guest memory access on COM2\n");

    mon_puts("\r\n");
    mon_puts("=== QuantaVirt Debug Monitor ===\r\n");
    mon_puts("Connected on COM2. Type 'help' for commands.\r\n");
    mon_puts("(qv) ");
#else
    kprintf("[DEBUG] COM2 debug monitor disabled (not built into this build%s)\n",
            requested ? "; debug_monitor=1 ignored" : "");
#endif
}

void debug_monitor_poll(svm_vcpu_t *vcpu)
{
#ifndef QV_DEBUG_MONITOR_BUILD
    (void)vcpu;
#else
    if (!g_initialized)
        return;

    /* Non-blocking: read all available characters from COM2 */
    while (serial_is_rx_ready(COM2_PORT)) {
        char c = serial_getchar(COM2_PORT);

        if (c == '\r' || c == '\n') {
            mon_puts("\r\n");
            g_cmdbuf[g_cmdpos] = '\0';
            parse_command(vcpu, g_cmdbuf);
            g_cmdpos = 0;
            mon_puts("(qv) ");
        } else if (c == '\b' || c == 0x7F) {
            /* Backspace */
            if (g_cmdpos > 0) {
                g_cmdpos--;
                mon_puts("\b \b");
            }
        } else if (g_cmdpos < CMD_BUF_SIZE - 1) {
            g_cmdbuf[g_cmdpos++] = c;
            mon_putc(c);  /* Echo */
        }
    }
#endif
}
