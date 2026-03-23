; ===========================================================================
; Dyber QuantaVirt BIOS -- System Services (INT 0x15)
; File: firmware/dyber-bios/system.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
;
; INT 0x15 handler for system services. Supports:
;   AH=0x24      A20 gate control
;   AH=0x88      Get extended memory size (above 1MB)
;   AH=0xC0      Get system configuration
;   AX=0xE801    Get memory size for large memories
;   AX=0xE820    System memory map (E820)
;   AX=0xEC00    Target operating mode
;
; Also provides:
;   - detect_memory: RAM size detection via CMOS + probe
;
; All code is 16-bit real mode.
; ===========================================================================

[BITS 16]

; ---------------------------------------------------------------------------
; CMOS register definitions
; ---------------------------------------------------------------------------
%define CMOS_ADDR_PORT       0x70
%define CMOS_DATA_PORT       0x71

; Extended memory size (KB above 1MB, capped at 64MB)
%define CMOS_EXT_MEM_LOW     0x17
%define CMOS_EXT_MEM_HIGH    0x18

; Memory above 16MB (in 64KB blocks)
%define CMOS_HIGH_MEM_LOW    0x30
%define CMOS_HIGH_MEM_HIGH   0x31

; Port for fast A20 gate
%define PORT_A20_FAST        0x92

; E820 memory type constants
%define E820_TYPE_USABLE     1
%define E820_TYPE_RESERVED   2
%define E820_TYPE_ACPI_RECL  3
%define E820_TYPE_ACPI_NVS   4

; E820 SMAP signature
%define SMAP_SIGNATURE       0x534D4150

; Stored detected memory size (set by detect_memory)
; We place this at a known address in the BIOS data extension area.
%define MEM_SIZE_KB_ADDR     0x7E10     ; 32-bit: total KB of RAM
%define MEM_SIZE_ABOVE1M     0x7E14     ; 32-bit: KB above 1MB

; Maximum E820 entries
%define E820_MAX_ENTRIES     5

; ===================================================================
;  INT 0x15 -- Main System Services Dispatcher
; ===================================================================
int15_handler:
    sti
    push bp
    mov bp, sp
    push ds
    push si

    ; Set DS to zero for flat addressing
    xor si, si
    mov ds, si

    ; Check for extended functions first (AX-based dispatch)
    cmp ax, 0xE820
    je .fn_e820
    cmp ax, 0xE801
    je .fn_e801
    cmp ax, 0xEC00
    je .fn_ec00

    ; AH-based dispatch
    cmp ah, 0x88
    je .fn_get_ext_mem
    cmp ah, 0x24
    je .fn_a20_gate
    cmp ah, 0xC0
    je .fn_get_config

    ; Unsupported function
    mov ah, 0x86                ; unsupported function
    jmp .return_error

; -------------------------------------------------------------------
; AH=0x88: Get extended memory size (above 1MB)
;   Returns: AX = KB of memory above 1MB (max 0xFFFF = 65535 KB)
; -------------------------------------------------------------------
.fn_get_ext_mem:
    ; Read CMOS extended memory registers (0x17 low, 0x18 high)
    call cmos_read_ext_mem      ; returns AX = KB above 1MB

    ; Cap at 0xFFFF (function can only report up to ~64MB)
    cmp eax, 0xFFFF
    jbe .ext_mem_ok
    mov ax, 0xFFFF
.ext_mem_ok:
    ; AH must be cleared on some implementations; here AX is the result
    jmp .return_ok

; -------------------------------------------------------------------
; AX=0xE801: Get memory size for large memories
;   Returns:
;     AX = CX = KB between 1MB and 16MB (max 15360 = 15MB)
;     BX = DX = number of 64KB blocks above 16MB
; -------------------------------------------------------------------
.fn_e801:
    push eax

    ; Get memory between 1MB and 16MB from CMOS (0x17/0x18)
    call cmos_read_ext_mem      ; AX = KB above 1MB (from CMOS)

    ; Cap at 15360 KB (15 MB, i.e., memory between 1MB and 16MB)
    cmp ax, 15360
    jbe .e801_below_cap
    mov ax, 15360
.e801_below_cap:
    mov cx, ax                  ; CX = AX = KB between 1MB-16MB

    ; Get memory above 16MB from CMOS (0x30/0x31) in 64KB blocks
    push ax
    mov al, CMOS_HIGH_MEM_LOW
    out CMOS_ADDR_PORT, al
    in al, CMOS_DATA_PORT
    mov bl, al

    mov al, CMOS_HIGH_MEM_HIGH
    out CMOS_ADDR_PORT, al
    in al, CMOS_DATA_PORT
    mov bh, al                  ; BX = 64KB blocks above 16MB
    pop ax

    mov dx, bx                  ; DX = BX

    pop eax                     ; discard saved eax
    mov ax, cx                  ; AX = CX

    jmp .return_ok

; -------------------------------------------------------------------
; AX=0xE820: System Memory Map
;   Input:
;     EAX = 0xE820
;     EBX = continuation value (0 = first call)
;     ECX = buffer size (must be >= 20)
;     EDX = 0x534D4150 ('SMAP')
;     ES:DI = output buffer
;   Returns:
;     EAX = 0x534D4150 ('SMAP')
;     EBX = next continuation (0 = last entry)
;     ECX = bytes written (20)
;     Buffer filled with: base(8), length(8), type(4)
; -------------------------------------------------------------------
.fn_e820:
    ; Verify SMAP signature in EDX
    cmp edx, SMAP_SIGNATURE
    jne .e820_bad_sig

    ; Buffer must be at least 20 bytes
    cmp ecx, 20
    jb .e820_bad_sig

    ; EBX = index into our memory map table (0..E820_MAX_ENTRIES-1)
    cmp ebx, E820_MAX_ENTRIES
    jae .e820_bad_sig

    ; Calculate top of usable RAM for entry 3
    ; Read stored memory size (KB above 1MB) from our detection area
    push eax
    mov eax, [ds:MEM_SIZE_ABOVE1M]
    test eax, eax
    jnz .e820_have_memsize

    ; If not yet detected, read from CMOS as fallback
    call cmos_read_ext_mem      ; AX = KB above 1MB
    movzx eax, ax
.e820_have_memsize:
    ; Convert KB above 1MB to byte address of top of RAM
    ; top = (KB_above_1M * 1024) + 0x100000
    shl eax, 10                 ; KB to bytes
    add eax, 0x100000           ; add 1MB base
    mov [cs:.e820_ram_top], eax
    pop eax

    ; Multiply EBX by 20 to index into the table
    ; Each entry is: base_lo(4), base_hi(4), len_lo(4), len_hi(4), type(4)
    push esi
    push ebx

    ; Build the entry based on EBX index
    ; We use computed entries rather than a static table so entry 3
    ; can use the detected RAM size dynamically.

    cmp ebx, 0
    je .e820_entry_0
    cmp ebx, 1
    je .e820_entry_1
    cmp ebx, 2
    je .e820_entry_2
    cmp ebx, 3
    je .e820_entry_3
    cmp ebx, 4
    je .e820_entry_4
    jmp .e820_done_last         ; should not reach here

; Entry 0: 0x00000000 - 0x0009FBFF  type=1 (usable, conventional)
.e820_entry_0:
    mov dword [es:di + 0],  0x00000000   ; base low
    mov dword [es:di + 4],  0x00000000   ; base high
    mov dword [es:di + 8],  0x0009FC00   ; length low (639 KB)
    mov dword [es:di + 12], 0x00000000   ; length high
    mov dword [es:di + 16], E820_TYPE_USABLE
    jmp .e820_next

; Entry 1: 0x0009FC00 - 0x0009FFFF  type=2 (reserved, EBDA)
.e820_entry_1:
    mov dword [es:di + 0],  0x0009FC00
    mov dword [es:di + 4],  0x00000000
    mov dword [es:di + 8],  0x00000400   ; 1 KB
    mov dword [es:di + 12], 0x00000000
    mov dword [es:di + 16], E820_TYPE_RESERVED
    jmp .e820_next

; Entry 2: 0x000F0000 - 0x000FFFFF  type=2 (reserved, BIOS ROM)
.e820_entry_2:
    mov dword [es:di + 0],  0x000F0000
    mov dword [es:di + 4],  0x00000000
    mov dword [es:di + 8],  0x00010000   ; 64 KB
    mov dword [es:di + 12], 0x00000000
    mov dword [es:di + 16], E820_TYPE_RESERVED
    jmp .e820_next

; Entry 3: 0x00100000 - (top of RAM)  type=1 (usable, extended)
.e820_entry_3:
    mov dword [es:di + 0],  0x00100000   ; base = 1MB
    mov dword [es:di + 4],  0x00000000
    ; Length = ram_top - 0x100000
    mov eax, [cs:.e820_ram_top]
    sub eax, 0x00100000
    mov dword [es:di + 8],  eax          ; length low
    mov dword [es:di + 12], 0x00000000   ; length high
    mov dword [es:di + 16], E820_TYPE_USABLE
    jmp .e820_next

; Entry 4: 0xFFFC0000 - 0xFFFFFFFF  type=2 (reserved, high BIOS)
.e820_entry_4:
    mov dword [es:di + 0],  0xFFFC0000
    mov dword [es:di + 4],  0x00000000
    mov dword [es:di + 8],  0x00040000   ; 256 KB
    mov dword [es:di + 12], 0x00000000
    mov dword [es:di + 16], E820_TYPE_RESERVED
    jmp .e820_done_last

.e820_next:
    pop ebx
    inc ebx                     ; next entry index
    pop esi

    mov eax, SMAP_SIGNATURE     ; EAX = 'SMAP'
    mov ecx, 20                 ; 20 bytes written
    jmp .return_ok

.e820_done_last:
    pop ebx
    pop esi
    xor ebx, ebx               ; EBX = 0 means last entry
    mov eax, SMAP_SIGNATURE
    mov ecx, 20
    jmp .return_ok

.e820_bad_sig:
    mov ah, 0x86                ; unsupported function
    jmp .return_error

; Local storage for E820 RAM top calculation
.e820_ram_top:  dd 0

; -------------------------------------------------------------------
; AH=0x24: A20 Gate Control
;   AL = 0x00: Disable A20
;   AL = 0x01: Enable A20
; -------------------------------------------------------------------
.fn_a20_gate:
    cmp al, 0x01
    je .a20_enable
    cmp al, 0x00
    je .a20_disable

    ; Query A20 status (AL=0x02)
    cmp al, 0x02
    je .a20_query

    ; Unknown sub-function
    mov ah, 0x86
    jmp .return_error

.a20_enable:
    ; Fast A20: read port 0x92, set bit 1, avoid toggling bit 0 (reset)
    in al, PORT_A20_FAST
    test al, 0x02
    jnz .a20_already_on         ; already enabled
    or al, 0x02                 ; set A20 bit
    and al, 0xFE                ; make sure reset bit is clear
    out PORT_A20_FAST, al

.a20_already_on:
    xor ah, ah                  ; success
    jmp .return_ok

.a20_disable:
    in al, PORT_A20_FAST
    and al, 0xFD                ; clear A20 bit
    and al, 0xFE                ; keep reset clear
    out PORT_A20_FAST, al
    xor ah, ah
    jmp .return_ok

.a20_query:
    in al, PORT_A20_FAST
    test al, 0x02
    jnz .a20_is_on
    xor al, al                  ; AL = 0: A20 disabled
    jmp .a20_query_done
.a20_is_on:
    mov al, 0x01                ; AL = 1: A20 enabled
.a20_query_done:
    xor ah, ah
    jmp .return_ok

; -------------------------------------------------------------------
; AH=0xC0: Get System Configuration
;   Returns: ES:BX = pointer to system descriptor table
; -------------------------------------------------------------------
.fn_get_config:
    ; Point ES:BX to our configuration table
    push cs
    pop es
    lea bx, [.sys_config_table]
    xor ah, ah
    jmp .return_ok

; System configuration descriptor table
.sys_config_table:
    dw 8                        ; table length (bytes following)
    db 0xFC                     ; model: AT compatible
    db 0x01                     ; submodel
    db 0x00                     ; BIOS revision
    db 0x74                     ; feature byte 1:
                                ;   bit 2 = extended BIOS area allocated
                                ;   bit 4 = INT 15/4F supported
                                ;   bit 5 = real-time clock present
                                ;   bit 6 = second 8259 present
    db 0x00                     ; feature byte 2
    db 0x00                     ; feature byte 3
    db 0x00                     ; feature byte 4
    db 0x00                     ; feature byte 5

; -------------------------------------------------------------------
; AX=0xEC00: Target Operating Mode
;   BL = 0x01: legacy mode target
;   BL = 0x02: long mode target
;   Just acknowledge and return success.
; -------------------------------------------------------------------
.fn_ec00:
    xor ah, ah                  ; success
    jmp .return_ok

; -------------------------------------------------------------------
; Common return paths
; -------------------------------------------------------------------
.return_ok:
    ; Clear carry flag in caller's FLAGS on the stack
    ; Stack: [bp+6]=FLAGS, [bp+4]=CS, [bp+2]=IP, [bp]=old bp
    and word [bp + 6], 0xFFFE   ; clear CF
    pop si
    pop ds
    pop bp
    iret

.return_error:
    ; Set carry flag in caller's FLAGS
    or word [bp + 6], 0x0001    ; set CF
    pop si
    pop ds
    pop bp
    iret


; ===================================================================
;  CMOS / Memory Helper Routines
; ===================================================================

; -------------------------------------------------------------------
; cmos_read_ext_mem:
;   Read extended memory size (KB above 1MB) from CMOS.
;   CMOS registers 0x17 (low) and 0x18 (high).
;   Returns: AX = KB above 1MB
;   Clobbers: none (except AX)
; -------------------------------------------------------------------
cmos_read_ext_mem:
    push dx

    ; Read low byte
    mov al, CMOS_EXT_MEM_LOW
    out CMOS_ADDR_PORT, al
    in al, CMOS_DATA_PORT
    mov dl, al                  ; DL = low byte

    ; Read high byte
    mov al, CMOS_EXT_MEM_HIGH
    out CMOS_ADDR_PORT, al
    in al, CMOS_DATA_PORT
    mov dh, al                  ; DH = high byte

    mov ax, dx                  ; AX = KB above 1MB

    pop dx
    ret

; -------------------------------------------------------------------
; cmos_read_high_mem:
;   Read memory above 16MB from CMOS (in 64KB blocks).
;   CMOS registers 0x30 (low) and 0x31 (high).
;   Returns: AX = number of 64KB blocks above 16MB
;   Clobbers: none (except AX)
; -------------------------------------------------------------------
cmos_read_high_mem:
    push dx

    mov al, CMOS_HIGH_MEM_LOW
    out CMOS_ADDR_PORT, al
    in al, CMOS_DATA_PORT
    mov dl, al

    mov al, CMOS_HIGH_MEM_HIGH
    out CMOS_ADDR_PORT, al
    in al, CMOS_DATA_PORT
    mov dh, al

    mov ax, dx

    pop dx
    ret


; ===================================================================
;  Memory Detection
; ===================================================================
;
; detect_memory:
;   Probes RAM size by reading CMOS values and then verifying
;   with write/read test patterns at 1MB boundaries.
;
;   Stores result at MEM_SIZE_KB_ADDR (total KB) and
;   MEM_SIZE_ABOVE1M (KB above 1MB).
;
;   Returns: EAX = total memory in KB
;
;   Must be called early during BIOS init, with A20 enabled
;   and in real mode (or unreal mode for addresses above 1MB).
;
;   Clobbers: EAX, EBX, ECX, EDX, ESI, DS
; ===================================================================

detect_memory:
    push es
    push edi

    ; Zero out DS for flat memory access
    xor ax, ax
    mov ds, ax

    ; --- Step 1: Read CMOS for initial estimate ---
    call cmos_read_ext_mem       ; AX = KB above 1MB from CMOS
    movzx eax, ax
    mov [ds:MEM_SIZE_ABOVE1M], eax

    ; Also get memory above 16MB
    call cmos_read_high_mem      ; AX = 64KB blocks above 16MB
    movzx ebx, ax
    shl ebx, 6                  ; convert 64KB blocks to KB
    ; Total above 1MB = CMOS_ext + high_mem_kb
    add eax, ebx
    ; If CMOS says > 15360 KB for ext, the high mem supplements it
    ; Use the combined value
    mov [ds:MEM_SIZE_ABOVE1M], eax

    ; --- Step 2: Verify by probing at 1MB boundaries ---
    ; We enter "unreal mode" temporarily to access memory above 1MB
    ; in real mode by loading a 4GB-limit segment descriptor.
    ;
    ; For simplicity in a hypervisor BIOS, we trust the CMOS values
    ; if they are nonzero. If CMOS reports 0, we probe.

    mov eax, [ds:MEM_SIZE_ABOVE1M]
    test eax, eax
    jnz .detect_from_cmos

    ; CMOS returned 0 -- probe memory manually
    ; We probe starting at 1MB (0x100000), stepping by 1MB (0x100000)
    ; Test pattern: write 0xAA55 at base, 0x55AA at base+2,
    ;               read back and verify.

    ; Enable A20 first (needed to access above 1MB)
    in al, PORT_A20_FAST
    or al, 0x02
    and al, 0xFE
    out PORT_A20_FAST, al

    ; Enter unreal mode: load a GDT with a 4GB data segment,
    ; switch to protected mode momentarily, load segment, switch back.
    call enter_unreal_mode

    mov esi, 0x100000            ; start at 1MB
    xor ecx, ecx                ; MB counter

.probe_loop:
    ; Safety limit: don't probe beyond 4GB (though in 16-bit we're limited)
    cmp esi, 0x10000000          ; cap at 256MB for probing
    jae .probe_done

    ; Save original value
    mov eax, [ds:esi]
    push eax

    ; Write test pattern
    mov dword [ds:esi], 0xAA5555AA

    ; Delay (avoid read-after-write hazard on some chipsets)
    ; Read from a port to add a small delay
    in al, 0x80

    ; Read back and verify
    mov eax, [ds:esi]
    cmp eax, 0xAA5555AA
    jne .probe_end

    ; Write inverse pattern
    mov dword [ds:esi], 0x55AAAA55
    in al, 0x80
    mov eax, [ds:esi]
    cmp eax, 0x55AAAA55
    jne .probe_end

    ; Restore original value
    pop eax
    mov [ds:esi], eax

    ; Advance by 1MB
    add esi, 0x100000
    inc ecx                     ; count MB
    jmp .probe_loop

.probe_end:
    ; Restore original value at failed address
    pop eax
    mov [ds:esi], eax

.probe_done:
    ; ECX = number of MB detected above 1MB
    mov eax, ecx
    shl eax, 10                 ; MB to KB
    mov [ds:MEM_SIZE_ABOVE1M], eax
    jmp .detect_calc_total

.detect_from_cmos:
    ; EAX already has KB above 1MB from CMOS

.detect_calc_total:
    ; Total KB = 1024 (conventional) + KB above 1MB
    mov eax, [ds:MEM_SIZE_ABOVE1M]
    add eax, 1024                ; add conventional 1MB
    mov [ds:MEM_SIZE_KB_ADDR], eax

    pop edi
    pop es
    ret


; -------------------------------------------------------------------
; enter_unreal_mode:
;   Temporarily enters protected mode to load a 4GB-limit data
;   segment, then returns to real mode with extended addressing.
;   Clobbers: EAX
; -------------------------------------------------------------------
enter_unreal_mode:
    push ds
    push es
    push eax

    cli

    ; Save real-mode segment registers
    push ds
    push es

    ; Load our temporary GDT
    lgdt [cs:.unreal_gdtr]

    ; Switch to protected mode (set PE bit in CR0)
    mov eax, cr0
    or al, 1
    mov cr0, eax

    ; A short jump to serialize the pipeline
    jmp 0x08:.unreal_pmode
.unreal_pmode:
    ; Load data segments with 4GB-limit descriptor (selector 0x10)
    mov ax, 0x10
    mov ds, ax
    mov es, ax

    ; Switch back to real mode
    mov eax, cr0
    and al, 0xFE
    mov cr0, eax

    jmp 0x00:.unreal_rmode
.unreal_rmode:

    ; Restore real-mode segment values (but the cached limits stay 4GB)
    pop es
    pop ds

    sti

    pop eax
    pop es
    pop ds
    ret

; Temporary GDT for unreal mode
align 8
.unreal_gdt:
    ; Null descriptor (selector 0x00)
    dq 0x0000000000000000
    ; Code descriptor (selector 0x08): base=0, limit=4GB, 16-bit
    dw 0xFFFF                   ; limit low
    dw 0x0000                   ; base low
    db 0x00                     ; base mid
    db 0x9A                     ; access: present, ring 0, code, readable
    db 0x8F                     ; granularity: 4KB, 16-bit, limit high=0xF
    db 0x00                     ; base high
    ; Data descriptor (selector 0x10): base=0, limit=4GB, 16-bit
    dw 0xFFFF
    dw 0x0000
    db 0x00
    db 0x92                     ; access: present, ring 0, data, writable
    db 0x8F                     ; granularity: 4KB, 16-bit, limit high=0xF
    db 0x00

.unreal_gdtr:
    dw (.unreal_gdtr - .unreal_gdt - 1)  ; GDT limit
    dd .unreal_gdt                        ; GDT base (linear address)


; ===================================================================
;  End of INT 0x15 System Services
; ===================================================================
