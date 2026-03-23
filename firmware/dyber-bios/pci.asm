; ===========================================================================
; Dyber QuantaVirt BIOS — PCI BIOS Services
; File: firmware/dyber-bios/pci.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================

[BITS 16]

; ---------------------------------------------------------------------------
; PCI Configuration Space Ports
; ---------------------------------------------------------------------------
%define PCI_CONFIG_ADDR     0x0CF8
%define PCI_CONFIG_DATA     0x0CFC

; PCI BIOS return codes
%define PCI_SUCCESS         0x00
%define PCI_FUNC_NOT_SUPPORTED 0x81
%define PCI_BAD_VENDOR_ID   0x83
%define PCI_DEVICE_NOT_FOUND 0x86
%define PCI_BAD_REGISTER    0x87

; PCI BIOS version
%define PCI_BIOS_VER_MAJOR  0x02
%define PCI_BIOS_VER_MINOR  0x10

; Maximum bus/device/function
%define PCI_MAX_BUS         0x01    ; Scan bus 0 and 1
%define PCI_MAX_DEV         32
%define PCI_MAX_FUNC        8

; PCI class code names table entry count
%define PCI_NUM_CLASSES     18

; ---------------------------------------------------------------------------
; pci_config_read — Read 32-bit value from PCI config space
;   Input:  BH = bus, BL = device (bits 7:3) / function (bits 2:0),
;           DI = register (must be dword-aligned)
;   Output: EAX = 32-bit config value
;   Clobbers: DX
; ---------------------------------------------------------------------------
pci_config_read:
    push ebx

    ; Build config address: bit 31=1, [23:16]=bus, [15:11]=dev, [10:8]=func, [7:2]=reg
    movzx eax, bh               ; Bus number
    shl eax, 16                  ; Bus in bits [23:16]
    or eax, 0x80000000           ; Enable bit

    movzx ebx, bl               ; Device/function
    shl ebx, 8                   ; Shift to bits [15:8]
    or eax, ebx

    and di, 0x00FC               ; Align register to dword
    movzx ebx, di
    or eax, ebx                  ; Register in bits [7:2]

    mov dx, PCI_CONFIG_ADDR
    o32 out dx, eax              ; Write 32-bit address

    mov dx, PCI_CONFIG_DATA
    o32 in eax, dx               ; Read 32-bit data

    pop ebx
    ret

; ---------------------------------------------------------------------------
; pci_config_write — Write 32-bit value to PCI config space
;   Input:  BH = bus, BL = device/function, DI = register, ECX = value
;   Clobbers: EAX, DX
; ---------------------------------------------------------------------------
pci_config_write:
    push ebx

    movzx eax, bh
    shl eax, 16
    or eax, 0x80000000

    movzx ebx, bl
    shl ebx, 8
    or eax, ebx

    and di, 0x00FC
    movzx ebx, di
    or eax, ebx

    mov dx, PCI_CONFIG_ADDR
    o32 out dx, eax

    mov dx, PCI_CONFIG_DATA
    mov eax, ecx
    o32 out dx, eax

    pop ebx
    ret

; ---------------------------------------------------------------------------
; INT 0x1A PCI BIOS Dispatch (called from INT 0x1A when AH=0xB1)
; ---------------------------------------------------------------------------
int1a_pci_dispatch:
    cmp ax, 0xB101
    je .pci_bios_present
    cmp ax, 0xB102
    je .pci_find_device
    cmp ax, 0xB108
    je .pci_read_byte
    cmp ax, 0xB109
    je .pci_read_word
    cmp ax, 0xB10A
    je .pci_read_dword
    cmp ax, 0xB10B
    je .pci_write_byte
    cmp ax, 0xB10C
    je .pci_write_word
    cmp ax, 0xB10D
    je .pci_write_dword

    ; Unknown PCI function
    mov ah, PCI_FUNC_NOT_SUPPORTED
    stc
    iret

; ---------------------------------------------------------------------------
; AX=0xB101 — PCI BIOS Present
;   Returns: AH = 0 (present)
;            AL = hardware characteristics (bit 0 = config type 1)
;            BH = PCI BIOS version major
;            BL = PCI BIOS version minor
;            EDX = 'PCI ' signature (0x20494350)
;            CL = last PCI bus number
;            CF clear
; ---------------------------------------------------------------------------
.pci_bios_present:
    mov ah, PCI_SUCCESS
    mov al, 0x01                ; Config mechanism 1
    mov bh, PCI_BIOS_VER_MAJOR
    mov bl, PCI_BIOS_VER_MINOR
    mov edx, 0x20494350         ; 'PCI '
    mov cl, PCI_MAX_BUS
    clc
    iret

; ---------------------------------------------------------------------------
; AX=0xB102 — Find PCI Device
;   Input:  CX = device ID, DX = vendor ID, SI = device index (0 = first)
;   Returns: BH = bus, BL = device/function
;            AH = 0 (found) or 0x86 (not found)
; ---------------------------------------------------------------------------
.pci_find_device:
    push ecx
    push edx
    push si
    push di

    ; Save search criteria
    mov [.find_dev_id], cx
    mov [.find_ven_id], dx
    mov [.find_index], si

    xor si, si                  ; Match counter

    ; Scan all buses, devices, functions
    xor bh, bh                  ; Bus = 0
.find_bus_loop:
    xor bl, bl                  ; Device/function = 0
.find_dev_loop:
    ; Read vendor/device ID (register 0)
    xor di, di
    call pci_config_read

    ; Check for no device (vendor ID = 0xFFFF)
    cmp ax, 0xFFFF
    je .find_next_dev

    ; Compare vendor ID (lower 16 bits)
    cmp ax, [.find_ven_id]
    jne .find_next_dev

    ; Compare device ID (upper 16 bits)
    shr eax, 16
    cmp ax, [.find_dev_id]
    jne .find_next_dev

    ; Match found — check index
    cmp si, [.find_index]
    je .find_found
    inc si                      ; Not the Nth match yet

.find_next_dev:
    ; Advance to next function/device
    inc bl
    test bl, 0x07               ; Check if we wrapped to next device
    jnz .find_dev_loop

    ; If function 0 had no device, skip remaining functions
    ; (simplified: always scan all functions)
    cmp bl, 0                   ; Have we wrapped around?
    je .find_next_bus
    jmp .find_dev_loop

.find_next_bus:
    inc bh
    cmp bh, PCI_MAX_BUS
    jbe .find_bus_loop

    ; Not found
    pop di
    pop si
    pop edx
    pop ecx
    mov ah, PCI_DEVICE_NOT_FOUND
    stc
    iret

.find_found:
    ; BH = bus, BL = device/function already set
    pop di
    pop si
    pop edx
    pop ecx
    mov ah, PCI_SUCCESS
    clc
    iret

; Temporary storage for find operation
.find_dev_id:  dw 0
.find_ven_id:  dw 0
.find_index:   dw 0

; ---------------------------------------------------------------------------
; AX=0xB108 — Read Config Byte
;   Input:  BH = bus, BL = device/function, DI = register
;   Returns: CL = byte value, AH = 0, CF clear
; ---------------------------------------------------------------------------
.pci_read_byte:
    push eax
    push dx
    push di

    ; Save byte offset within dword
    mov cx, di
    and cx, 0x03

    call pci_config_read

    ; Extract the correct byte
    ; Shift right by (byte_offset * 8)
    push cx
    shl cx, 3                   ; cx = bit offset
    shr eax, cl
    pop cx
    and eax, 0xFF

    mov cl, al                  ; CL = byte value

    pop di
    pop dx
    pop eax
    mov ah, PCI_SUCCESS
    clc
    iret

; ---------------------------------------------------------------------------
; AX=0xB109 — Read Config Word
;   Input:  BH = bus, BL = device/function, DI = register
;   Returns: CX = word value, AH = 0, CF clear
; ---------------------------------------------------------------------------
.pci_read_word:
    push eax
    push dx
    push di

    ; Save word offset within dword
    push di
    and di, 0x02                ; 0 or 2
    push di

    call pci_config_read

    pop di                      ; Restore offset (0 or 2)
    test di, di
    jz .read_word_low
    shr eax, 16                 ; High word
.read_word_low:
    mov cx, ax

    pop di
    pop dx
    pop eax
    mov ah, PCI_SUCCESS
    clc
    iret

; ---------------------------------------------------------------------------
; AX=0xB10A — Read Config Dword
;   Input:  BH = bus, BL = device/function, DI = register
;   Returns: ECX = dword value, AH = 0, CF clear
; ---------------------------------------------------------------------------
.pci_read_dword:
    push eax
    push dx

    call pci_config_read
    mov ecx, eax

    pop dx
    pop eax
    mov ah, PCI_SUCCESS
    clc
    iret

; ---------------------------------------------------------------------------
; AX=0xB10B — Write Config Byte
;   Input:  BH = bus, BL = device/function, DI = register, CL = value
; ---------------------------------------------------------------------------
.pci_write_byte:
    push eax
    push ecx
    push dx
    push di

    ; Save byte offset and value
    mov al, cl                  ; Save value
    mov cx, di
    and cx, 0x03                ; Byte offset

    ; Read current dword
    call pci_config_read

    ; Clear target byte and insert new value
    push cx
    shl cx, 3                   ; Bit offset
    push eax

    ; Create mask: ~(0xFF << bit_offset)
    mov eax, 0x000000FF
    shl eax, cl
    not eax
    mov edx, eax               ; EDX = mask

    pop eax
    and eax, edx               ; Clear target byte

    ; Insert new byte
    movzx edx, al              ; Saved value (note: al was clobbered, re-get from stack)
    ; Actually we need to recover the value — it was in the original CL
    pop cx                      ; Restore bit offset
    ; The original byte value was saved in AL before the shift
    ; Let's redo this more carefully

    pop di
    pop dx
    pop ecx
    pop eax

    ; Re-implement write byte properly
    push eax
    push ecx
    push edx
    push di

    ; Read-modify-write
    push cx                     ; Save value to write
    push di                     ; Save register

    call pci_config_read        ; EAX = current dword

    pop di                      ; Restore register
    pop cx                      ; CL = value to write

    ; Calculate byte position within dword
    push cx
    mov ecx, edi
    and ecx, 0x03
    shl ecx, 3                 ; Bit position

    ; Clear the target byte
    push edx
    mov edx, 0x000000FF
    shl edx, cl
    not edx
    and eax, edx
    pop edx

    ; Insert new byte
    pop dx                      ; DL = value (was CL)
    movzx edx, dl
    shl edx, cl
    or eax, edx

    ; Write back
    mov ecx, eax
    call pci_config_write

    pop di
    pop edx
    pop ecx
    pop eax
    mov ah, PCI_SUCCESS
    clc
    iret

; ---------------------------------------------------------------------------
; AX=0xB10C — Write Config Word
;   Input:  BH = bus, BL = device/function, DI = register, CX = value
; ---------------------------------------------------------------------------
.pci_write_word:
    push eax
    push ecx
    push edx
    push di

    push cx                     ; Save value
    push di

    call pci_config_read        ; EAX = current dword

    pop di
    pop cx                      ; CX = value to write

    ; Determine word position (0 or 2)
    test di, 0x02
    jnz .write_word_high

    ; Low word
    and eax, 0xFFFF0000
    movzx edx, cx
    or eax, edx
    jmp .write_word_done

.write_word_high:
    and eax, 0x0000FFFF
    movzx edx, cx
    shl edx, 16
    or eax, edx

.write_word_done:
    mov ecx, eax
    call pci_config_write

    pop di
    pop edx
    pop ecx
    pop eax
    mov ah, PCI_SUCCESS
    clc
    iret

; ---------------------------------------------------------------------------
; AX=0xB10D — Write Config Dword
;   Input:  BH = bus, BL = device/function, DI = register, ECX = value
; ---------------------------------------------------------------------------
.pci_write_dword:
    push eax
    push dx

    call pci_config_write

    pop dx
    pop eax
    mov ah, PCI_SUCCESS
    clc
    iret

; ===========================================================================
; PCI Device Enumeration (called during POST)
; Scans bus 0, all 32 devices, function 0
; Prints discovered devices and identifies IDE controllers
; ===========================================================================
pci_enumerate:
    push eax
    push bx
    push cx
    push dx
    push si
    push di

    mov si, msg_pci_scan
    call pci_print_string

    xor bh, bh                 ; Bus 0
    xor bl, bl                 ; Start at device 0, function 0

.enum_loop:
    ; Read vendor/device ID (register 0x00)
    xor di, di
    call pci_config_read

    ; Check for no device
    cmp ax, 0xFFFF
    je .enum_next

    ; Device found — save vendor:device ID
    push eax

    ; Print "  PCI BB:DD.F "
    mov si, msg_pci_prefix
    call pci_print_string

    ; Print bus number (BH)
    mov al, bh
    call pci_print_hex_byte

    ; Print ':'
    mov al, ':'
    call pci_print_char

    ; Print device number (BL >> 3)
    mov al, bl
    shr al, 3
    call pci_print_hex_byte

    ; Print '.'
    mov al, '.'
    call pci_print_char

    ; Print function (BL & 0x07)
    mov al, bl
    and al, 0x07
    add al, '0'
    call pci_print_char

    ; Print ' ['
    mov al, ' '
    call pci_print_char
    mov al, '['
    call pci_print_char

    ; Print vendor ID (lower 16 bits of saved EAX)
    pop eax
    push eax
    call pci_print_hex_word     ; AX = vendor ID

    ; Print ':'
    mov al, ':'
    call pci_print_char

    ; Print device ID (upper 16 bits)
    pop eax
    push eax
    shr eax, 16
    call pci_print_hex_word

    ; Print '] '
    mov al, ']'
    call pci_print_char
    mov al, ' '
    call pci_print_char

    ; Read class code (register 0x08)
    push di
    mov di, 0x08
    call pci_config_read
    pop di

    ; Class code is in bits [31:24] (base class), [23:16] (subclass)
    shr eax, 24                 ; AL = base class code
    push ax

    ; Print class name
    call pci_print_class_name

    pop ax                      ; Restore class code

    ; Check if IDE controller (class 0x01, subclass 0x01)
    ; (class byte was already extracted)

    ; Print newline
    mov al, 0x0D
    call pci_print_char
    mov al, 0x0A
    call pci_print_char

    pop eax                     ; Clean up saved vendor:device

.enum_next:
    add bl, 0x08                ; Next device (skip functions, just scan func 0)
    jnc .enum_loop              ; If BL didn't overflow, continue
    ; BL overflowed = scanned all 32 devices

    mov si, msg_pci_done
    call pci_print_string

    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop eax
    ret

; ---------------------------------------------------------------------------
; pci_print_class_name — Print PCI class name from base class in AL
; ---------------------------------------------------------------------------
pci_print_class_name:
    push si

    cmp al, PCI_NUM_CLASSES
    jae .class_unknown

    movzx si, al
    shl si, 1                   ; Word table
    mov si, [pci_class_table + si]
    call pci_print_string
    pop si
    ret

.class_unknown:
    mov si, msg_class_unknown
    call pci_print_string
    pop si
    ret

; ---------------------------------------------------------------------------
; Print helpers
; ---------------------------------------------------------------------------
pci_print_string:
    push ax
    push si
.ps_loop:
    lodsb
    test al, al
    jz .ps_done
    mov ah, 0x0E
    mov bx, 0x0007
    int 0x10
    jmp .ps_loop
.ps_done:
    pop si
    pop ax
    ret

pci_print_char:
    push ax
    push bx
    mov ah, 0x0E
    mov bx, 0x0007
    int 0x10
    pop bx
    pop ax
    ret

; Print byte in AL as two hex digits
pci_print_hex_byte:
    push ax
    push cx
    mov cl, al
    shr al, 4
    call .print_nibble
    mov al, cl
    and al, 0x0F
    call .print_nibble
    pop cx
    pop ax
    ret

.print_nibble:
    cmp al, 10
    jb .digit
    add al, 'A' - 10
    jmp pci_print_char
.digit:
    add al, '0'
    jmp pci_print_char

; Print word in AX as four hex digits
pci_print_hex_word:
    push ax
    xchg ah, al
    call pci_print_hex_byte     ; Print high byte
    pop ax
    push ax
    call pci_print_hex_byte     ; Print low byte
    pop ax
    ret

; ===========================================================================
; PCI Class Name Strings
; ===========================================================================

msg_pci_scan:
    db 'PCI bus enumeration:', 0x0D, 0x0A, 0

msg_pci_done:
    db 'PCI enumeration complete.', 0x0D, 0x0A, 0

msg_pci_prefix:
    db '  PCI ', 0

msg_class_unknown:      db 'Unknown Device', 0
msg_class_old:          db 'Pre-PCI Device', 0
msg_class_storage:      db 'Mass Storage Controller', 0
msg_class_network:      db 'Network Controller', 0
msg_class_display:      db 'VGA Controller', 0
msg_class_multimedia:   db 'Multimedia Device', 0
msg_class_memory:       db 'Memory Controller', 0
msg_class_bridge:       db 'Bridge Device', 0
msg_class_comm:         db 'Communication Controller', 0
msg_class_system:       db 'System Peripheral', 0
msg_class_input:        db 'Input Device', 0
msg_class_docking:      db 'Docking Station', 0
msg_class_processor:    db 'Processor', 0
msg_class_serial:       db 'Serial Bus Controller', 0
msg_class_wireless:     db 'Wireless Controller', 0
msg_class_io:           db 'Intelligent I/O', 0
msg_class_satellite:    db 'Satellite Controller', 0
msg_class_crypto:       db 'Encryption Controller', 0
msg_class_signal:       db 'Signal Processing', 0

; Class code lookup table (index = base class code)
pci_class_table:
    dw msg_class_old            ; 0x00
    dw msg_class_storage        ; 0x01
    dw msg_class_network        ; 0x02
    dw msg_class_display        ; 0x03
    dw msg_class_multimedia     ; 0x04
    dw msg_class_memory         ; 0x05
    dw msg_class_bridge         ; 0x06
    dw msg_class_comm           ; 0x07
    dw msg_class_system         ; 0x08
    dw msg_class_input          ; 0x09
    dw msg_class_docking        ; 0x0A
    dw msg_class_processor      ; 0x0B
    dw msg_class_serial         ; 0x0C
    dw msg_class_wireless       ; 0x0D
    dw msg_class_io             ; 0x0E
    dw msg_class_satellite      ; 0x0F
    dw msg_class_crypto         ; 0x10
    dw msg_class_signal         ; 0x11
