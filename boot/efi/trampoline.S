/* ===========================================================================
 * QuantaVirt - UEFI loader: hand-off to the Multiboot2 entry point
 * Copyright (c) 2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * UEFI runs qvboot in 64-bit long mode with identity paging. The kernel's
 * Multiboot2 entry wants 32-bit protected mode with paging off, EAX = the
 * Multiboot2 magic and EBX = the information structure (Multiboot2 spec,
 * "I386 machine state"). This code makes that switch.
 *
 * It is copied to a page below 4 GiB (qvboot.c) and called after
 * ExitBootServices as  void tramp(struct qv_tramp_params *p)  (MS ABI: p in
 * RCX). It uses no absolute addresses, so it runs wherever it is copied.
 * The parameter block (qvboot.c, struct qv_tramp_params):
 *    +0   GDTR (limit, base)  -> the GDT at +32
 *    +16  kernel entry point
 *    +20  Multiboot2 information structure
 *    +24  address of qv_tramp_code32 in the copy
 *    +28  stack top
 *    +32  GDT: null, 32-bit code (0x08), 32-bit data (0x10)
 * ===========================================================================
 */

    .intel_syntax noprefix
    .text
    .globl qv_tramp_start
    .globl qv_tramp_code32
    .globl qv_tramp_end

    .code64
qv_tramp_start:
    cli
    lgdt    [rcx]
    mov     esi, dword ptr [rcx + 16]
    mov     ebx, dword ptr [rcx + 20]
    mov     edx, dword ptr [rcx + 24]
    mov     esp, dword ptr [rcx + 28]

    /* CR0.PG cannot be cleared with CR4.PCIDE set. */
    mov     rax, cr4
    and     rax, 0xfffffffffffdffff
    mov     cr4, rax

    /* Far return into the 32-bit code segment: compatibility mode. */
    push    0x08
    push    rdx
    .byte   0x48, 0xcb              /* retfq */

    .code32
qv_tramp_code32:
    mov     ax, 0x10
    mov     ds, ax
    mov     es, ax
    mov     fs, ax
    mov     gs, ax
    mov     ss, ax

    /* Paging off leaves long mode; then clear EFER.LME and CR4.PAE. */
    mov     eax, cr0
    and     eax, 0x7fffffff
    mov     cr0, eax
    mov     ecx, 0xC0000080
    rdmsr
    and     eax, 0xfffffeff
    wrmsr
    mov     eax, cr4
    and     eax, 0xffffffdf
    mov     cr4, eax

    mov     eax, 0x36d76289         /* MULTIBOOT2_BOOTLOADER_MAGIC */
    jmp     esi
qv_tramp_end:
