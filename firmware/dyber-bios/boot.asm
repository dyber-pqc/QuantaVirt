; ===========================================================================
; Dyber QuantaVirt BIOS — Boot Manager
; File: firmware/dyber-bios/boot.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================

[BITS 16]

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------
%define BOOT_SEG            0x0000
%define BOOT_OFF            0x7C00
%define BOOT_SIG            0xAA55
%define MBR_SIG_OFFSET      0x01FE

; IDE I/O ports
%define IDE_PRI_DATA        0x1F0
%define IDE_PRI_ERROR       0x1F1
%define IDE_PRI_COUNT       0x1F2
%define IDE_PRI_LBA_LO      0x1F3
%define IDE_PRI_LBA_MID     0x1F4
%define IDE_PRI_LBA_HI      0x1F5
%define IDE_PRI_DRIVE       0x1F6
%define IDE_PRI_STATUS      0x1F7
%define IDE_PRI_CMD         0x1F7

%define IDE_SEC_DATA        0x170
%define IDE_SEC_STATUS      0x177
%define IDE_SEC_CMD         0x177
%define IDE_SEC_DRIVE       0x176

%define IDE_STATUS_BSY      0x80
%define IDE_STATUS_DRDY     0x40
%define IDE_STATUS_DRQ      0x08
%define IDE_STATUS_ERR      0x01

%define IDE_CMD_IDENTIFY    0xEC

; Boot device types
%define BOOT_DEV_NONE       0
%define BOOT_DEV_CDROM      1
%define BOOT_DEV_HDD        2
%define BOOT_DEV_PXE        3

; Maximum boot devices
%define MAX_BOOT_DEVS       4

; ---------------------------------------------------------------------------
; Boot device list (stored in BSS-like area)
; Each entry: 1 byte type, 1 byte drive number, 2 bytes reserved
; ---------------------------------------------------------------------------
boot_dev_count:  db 0
boot_dev_list:   times MAX_BOOT_DEVS * 4 db 0

; Detected disk size in MB (for display)
boot_hdd_size_mb: dw 0

; F12 pressed flag
boot_f12_pressed: db 0

; ---------------------------------------------------------------------------
; boot_detect_devices — Probe IDE controllers for bootable devices
; Called during POST
; ---------------------------------------------------------------------------
boot_detect_devices:
    push ax
    push bx
    push cx
    push dx
    push si
    push di

    mov byte [boot_dev_count], 0

    ; --- Probe IDE primary master (0x1F0, drive 0xA0) ---
    mov dx, IDE_PRI_DRIVE
    mov al, 0xA0                ; Master
    out dx, al

    ; Small delay for drive select
    call .ide_delay

    ; Send IDENTIFY DEVICE command
    mov dx, IDE_PRI_CMD
    mov al, IDE_CMD_IDENTIFY
    out dx, al

    call .ide_delay

    ; Check status
    mov dx, IDE_PRI_STATUS
    in al, dx
    test al, al
    jz .probe_pri_slave         ; Status 0 = no device

    ; Wait for BSY to clear
    call .ide_wait_pri
    jc .probe_pri_slave         ; Timeout

    ; Check LBA mid/hi for ATAPI signature
    mov dx, IDE_PRI_LBA_MID
    in al, dx
    mov ah, al
    mov dx, IDE_PRI_LBA_HI
    in al, dx
    ; ATAPI signature: mid=0x14, hi=0xEB
    cmp ax, 0xEB14
    je .found_pri_cdrom

    ; Not ATAPI — check if DRQ set (HDD responded to IDENTIFY)
    mov dx, IDE_PRI_STATUS
    in al, dx
    test al, IDE_STATUS_DRQ
    jz .probe_pri_slave

    ; HDD found on primary master — read identify data to get size
    call .read_identify_size_pri
    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_HDD
    mov byte [si + 1], 0x80     ; Drive 0x80
    inc byte [boot_dev_count]

    ; Print detection
    mov si, msg_hdd_found
    call boot_print_string
    jmp .probe_pri_slave

.found_pri_cdrom:
    ; Flush remaining identify data if DRQ
    mov dx, IDE_PRI_STATUS
    in al, dx
    test al, IDE_STATUS_DRQ
    jz .add_pri_cdrom
    mov cx, 256
    mov dx, IDE_PRI_DATA
.flush_pri_cd:
    in ax, dx
    loop .flush_pri_cd

.add_pri_cdrom:
    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_CDROM
    mov byte [si + 1], 0xE0     ; CD-ROM drive number
    inc byte [boot_dev_count]

    mov si, msg_cdrom_found
    call boot_print_string

.probe_pri_slave:
    ; --- Probe IDE primary slave (0x1F0, drive 0xB0) ---
    mov dx, IDE_PRI_DRIVE
    mov al, 0xB0                ; Slave
    out dx, al
    call .ide_delay

    mov dx, IDE_PRI_CMD
    mov al, IDE_CMD_IDENTIFY
    out dx, al
    call .ide_delay

    mov dx, IDE_PRI_STATUS
    in al, dx
    test al, al
    jz .probe_sec_master

    call .ide_wait_pri
    jc .probe_sec_master

    ; Check for ATAPI
    mov dx, IDE_PRI_LBA_MID
    in al, dx
    mov ah, al
    mov dx, IDE_PRI_LBA_HI
    in al, dx
    cmp ax, 0xEB14
    je .found_slave_cdrom

    ; Check for HDD
    mov dx, IDE_PRI_STATUS
    in al, dx
    test al, IDE_STATUS_DRQ
    jz .probe_sec_master

    ; Slave HDD
    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_HDD
    mov byte [si + 1], 0x81
    inc byte [boot_dev_count]

    mov si, msg_hdd_found
    call boot_print_string
    jmp .probe_sec_master

.found_slave_cdrom:
    mov dx, IDE_PRI_STATUS
    in al, dx
    test al, IDE_STATUS_DRQ
    jz .add_slave_cd
    mov cx, 256
    mov dx, IDE_PRI_DATA
.flush_slave_cd:
    in ax, dx
    loop .flush_slave_cd
.add_slave_cd:
    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_CDROM
    mov byte [si + 1], 0xE1
    inc byte [boot_dev_count]

    mov si, msg_cdrom_found
    call boot_print_string

.probe_sec_master:
    ; --- Probe IDE secondary master (0x170, drive 0xA0) ---
    mov dx, IDE_SEC_DRIVE
    mov al, 0xA0
    out dx, al
    call .ide_delay

    mov dx, IDE_SEC_CMD
    mov al, IDE_CMD_IDENTIFY
    out dx, al
    call .ide_delay

    mov dx, IDE_SEC_STATUS
    in al, dx
    test al, al
    jz .probe_sec_slave

    call .ide_wait_sec
    jc .probe_sec_slave

    ; Check ATAPI signature on secondary
    mov dx, 0x174               ; Secondary LBA mid
    in al, dx
    mov ah, al
    mov dx, 0x175               ; Secondary LBA hi
    in al, dx
    cmp ax, 0xEB14
    je .found_sec_cdrom

    ; Secondary master HDD
    mov dx, IDE_SEC_STATUS
    in al, dx
    test al, IDE_STATUS_DRQ
    jz .probe_sec_slave

    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_HDD
    mov byte [si + 1], 0x82
    inc byte [boot_dev_count]

    mov si, msg_hdd_found
    call boot_print_string
    jmp .probe_sec_slave

.found_sec_cdrom:
    mov dx, IDE_SEC_STATUS
    in al, dx
    test al, IDE_STATUS_DRQ
    jz .add_sec_cd
    mov cx, 256
    mov dx, IDE_SEC_DATA
.flush_sec_cd:
    in ax, dx
    loop .flush_sec_cd
.add_sec_cd:
    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_CDROM
    mov byte [si + 1], 0xE2
    inc byte [boot_dev_count]

    mov si, msg_cdrom_found
    call boot_print_string

.probe_sec_slave:
    ; --- Probe IDE secondary slave (0x170, drive 0xB0) ---
    mov dx, IDE_SEC_DRIVE
    mov al, 0xB0
    out dx, al
    call .ide_delay

    mov dx, IDE_SEC_CMD
    mov al, IDE_CMD_IDENTIFY
    out dx, al
    call .ide_delay

    mov dx, IDE_SEC_STATUS
    in al, dx
    test al, al
    jz .scan_pxe

    call .ide_wait_sec
    jc .scan_pxe

    mov dx, 0x174
    in al, dx
    mov ah, al
    mov dx, 0x175
    in al, dx
    cmp ax, 0xEB14
    je .found_sec_slave_cdrom

    mov dx, IDE_SEC_STATUS
    in al, dx
    test al, IDE_STATUS_DRQ
    jz .scan_pxe

    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_HDD
    mov byte [si + 1], 0x83
    inc byte [boot_dev_count]

    mov si, msg_hdd_found
    call boot_print_string
    jmp .scan_pxe

.found_sec_slave_cdrom:
    mov dx, IDE_SEC_STATUS
    in al, dx
    test al, IDE_STATUS_DRQ
    jz .add_sec_slave_cd
    mov cx, 256
    mov dx, 0x170
.flush_sec_slave:
    in ax, dx
    loop .flush_sec_slave
.add_sec_slave_cd:
    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_CDROM
    mov byte [si + 1], 0xE3
    inc byte [boot_dev_count]

    mov si, msg_cdrom_found
    call boot_print_string

.scan_pxe:
    ; --- Scan for PXE Option ROM (0xC0000-0xDFFFF) ---
    mov ax, 0xC000              ; Start segment
.pxe_scan_loop:
    mov es, ax
    cmp word [es:0x0000], 0xAA55  ; ROM signature
    jne .pxe_next

    ; ROM found — check if it's PXE (simplified: just mark as network boot)
    mov si, boot_dev_list
    movzx bx, byte [boot_dev_count]
    cmp bl, MAX_BOOT_DEVS
    jge .detect_done
    shl bx, 2
    add si, bx
    mov byte [si], BOOT_DEV_PXE
    mov byte [si + 1], 0x00
    inc byte [boot_dev_count]

    mov si, msg_pxe_found
    call boot_print_string
    jmp .detect_done            ; Only add one PXE entry

.pxe_next:
    add ax, 0x0080              ; Next 2KB boundary (ROM aligned to 2KB)
    cmp ax, 0xE000
    jb .pxe_scan_loop

.detect_done:
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret

; ---------------------------------------------------------------------------
; IDE helper: wait for BSY clear on primary controller
;   Returns: CF set on timeout
; ---------------------------------------------------------------------------
.ide_wait_pri:
    push cx
    mov cx, 0xFFFF
.wait_pri_loop:
    mov dx, IDE_PRI_STATUS
    in al, dx
    test al, IDE_STATUS_BSY
    jz .wait_pri_done
    loop .wait_pri_loop
    stc                         ; Timeout
    pop cx
    ret
.wait_pri_done:
    clc
    pop cx
    ret

; ---------------------------------------------------------------------------
; IDE helper: wait for BSY clear on secondary controller
;   Returns: CF set on timeout
; ---------------------------------------------------------------------------
.ide_wait_sec:
    push cx
    mov cx, 0xFFFF
.wait_sec_loop:
    mov dx, IDE_SEC_STATUS
    in al, dx
    test al, IDE_STATUS_BSY
    jz .wait_sec_done
    loop .wait_sec_loop
    stc
    pop cx
    ret
.wait_sec_done:
    clc
    pop cx
    ret

; ---------------------------------------------------------------------------
; IDE helper: small delay (read alternate status 4 times)
; ---------------------------------------------------------------------------
.ide_delay:
    push ax
    push dx
    mov dx, 0x3F6               ; Primary alternate status
    in al, dx
    in al, dx
    in al, dx
    in al, dx
    pop dx
    pop ax
    ret

; ---------------------------------------------------------------------------
; Read IDENTIFY data and extract disk size (primary controller)
; ---------------------------------------------------------------------------
.read_identify_size_pri:
    push cx
    push dx
    push di
    push es

    ; Read 256 words of identify data to a temp buffer
    mov ax, 0x0000
    mov es, ax
    mov di, 0x7000              ; Temp buffer at 0x7000
    mov cx, 256
    mov dx, IDE_PRI_DATA
    rep insw

    ; Words 60-61: total addressable sectors (LBA28)
    mov ax, [es:0x7000 + 60*2]
    mov dx, [es:0x7000 + 61*2]
    ; Convert sectors to MB: divide by 2048 (sectors / 2048 = MB)
    ; DX:AX / 2048 -> shift right by 11
    shr dx, 1
    rcr ax, 1                   ; /2
    mov cx, 10
.shift_size:
    shr dx, 1
    rcr ax, 1
    loop .shift_size
    mov [boot_hdd_size_mb], ax

    pop es
    pop di
    pop dx
    pop cx
    ret

; ---------------------------------------------------------------------------
; boot_check_f12 — Check if F12 was pressed during POST
; Sets boot_f12_pressed flag
; ---------------------------------------------------------------------------
boot_check_f12:
    push ax
    push ds

    mov ax, 0x0040
    mov ds, ax

    ; Check keyboard buffer for F12 scancode (0x86 for F12 extended)
    ; Simplified: check AH=0x01 for any key, look for F12 scancode 0x58
    mov ah, 0x01
    int 0x16
    jz .no_f12                  ; No key in buffer

    ; Check if it's F12 (scancode 0x58 in BIOS, or 0x86 extended)
    cmp ah, 0x58
    je .got_f12
    cmp ah, 0x86
    je .got_f12
    jmp .no_f12

.got_f12:
    ; Consume the key
    mov ah, 0x00
    int 0x16
    mov byte [boot_f12_pressed], 1

.no_f12:
    pop ds
    pop ax
    ret

; ---------------------------------------------------------------------------
; boot_menu — Display boot device selection menu
; Returns: boot device index in AL (0-based)
; ---------------------------------------------------------------------------
boot_menu:
    push bx
    push cx
    push si

    ; Print menu header
    mov si, msg_menu_header
    call boot_print_string

    ; List detected devices
    movzx cx, byte [boot_dev_count]
    test cx, cx
    jz .menu_no_devices

    xor bx, bx                 ; Device index
.menu_list_loop:
    cmp bx, cx
    jge .menu_prompt

    ; Print "    N. "
    mov al, '0'
    add al, bl
    inc al                      ; 1-based display
    push ax
    mov si, msg_menu_indent
    call boot_print_string
    pop ax
    mov ah, 0x0E
    int 0x10
    mov al, '.'
    int 0x10
    mov al, ' '
    int 0x10

    ; Print device type
    mov si, boot_dev_list
    push bx
    shl bx, 2
    add si, bx
    mov al, [si]
    pop bx

    cmp al, BOOT_DEV_CDROM
    je .menu_print_cdrom
    cmp al, BOOT_DEV_HDD
    je .menu_print_hdd
    cmp al, BOOT_DEV_PXE
    je .menu_print_pxe
    jmp .menu_next

.menu_print_cdrom:
    push si
    mov si, msg_dev_cdrom
    call boot_print_string
    pop si
    jmp .menu_next

.menu_print_hdd:
    push si
    mov si, msg_dev_hdd
    call boot_print_string
    pop si
    jmp .menu_next

.menu_print_pxe:
    push si
    mov si, msg_dev_pxe
    call boot_print_string
    pop si

.menu_next:
    inc bx
    jmp .menu_list_loop

.menu_prompt:
    mov si, msg_menu_prompt
    call boot_print_string

    ; Wait for key
    mov ah, 0x00
    int 0x16

    ; Check for Enter (default boot order)
    cmp al, 0x0D
    je .menu_default

    ; Check for digit 1-9
    sub al, '1'
    jb .menu_prompt             ; Invalid
    cmp al, [boot_dev_count]
    jge .menu_prompt            ; Out of range

    ; Return selected index
    pop si
    pop cx
    pop bx
    ret

.menu_default:
    xor al, al                 ; First device
    pop si
    pop cx
    pop bx
    ret

.menu_no_devices:
    mov si, msg_no_boot_dev
    call boot_print_string
    mov al, 0xFF                ; No device
    pop si
    pop cx
    pop bx
    ret

; ---------------------------------------------------------------------------
; INT 0x19 — Bootstrap Loader
; ---------------------------------------------------------------------------
int19_handler:
    ; Reset segment registers
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00              ; Stack below boot sector

    ; Check if F12 was pressed for boot menu
    cmp byte [boot_f12_pressed], 1
    jne .auto_boot

    ; Show boot menu
    call boot_menu
    cmp al, 0xFF
    je .boot_failure

    ; Try selected device
    movzx bx, al
    shl bx, 2
    mov al, [boot_dev_list + bx]
    mov dl, [boot_dev_list + bx + 1]

    cmp al, BOOT_DEV_CDROM
    je .try_cdrom
    cmp al, BOOT_DEV_HDD
    je .try_hdd
    cmp al, BOOT_DEV_PXE
    je .try_pxe
    jmp .boot_failure

.auto_boot:
    ; Try boot devices in priority order
    ; Priority: CD-ROM first, then HDD, then PXE
    movzx cx, byte [boot_dev_count]
    test cx, cx
    jz .boot_failure

    ; First pass: look for CD-ROM
    xor bx, bx
.scan_cdrom:
    cmp bx, cx
    jge .scan_hdd
    push bx
    shl bx, 2
    cmp byte [boot_dev_list + bx], BOOT_DEV_CDROM
    pop bx
    jne .scan_cdrom_next
    push bx
    shl bx, 2
    mov dl, [boot_dev_list + bx + 1]
    pop bx
    jmp .try_cdrom

.scan_cdrom_next:
    inc bx
    jmp .scan_cdrom

    ; Second pass: look for HDD
.scan_hdd:
    xor bx, bx
.scan_hdd_loop:
    cmp bx, cx
    jge .scan_pxe_boot
    push bx
    shl bx, 2
    cmp byte [boot_dev_list + bx], BOOT_DEV_HDD
    pop bx
    jne .scan_hdd_next
    push bx
    shl bx, 2
    mov dl, [boot_dev_list + bx + 1]
    pop bx
    jmp .try_hdd

.scan_hdd_next:
    inc bx
    jmp .scan_hdd_loop

    ; Third pass: PXE
.scan_pxe_boot:
    xor bx, bx
.scan_pxe_loop:
    cmp bx, cx
    jge .boot_failure
    push bx
    shl bx, 2
    cmp byte [boot_dev_list + bx], BOOT_DEV_PXE
    pop bx
    jne .scan_pxe_next
    jmp .try_pxe

.scan_pxe_next:
    inc bx
    jmp .scan_pxe_loop

; ---------------------------------------------------------------------------
; Boot from CD-ROM (El Torito)
; ---------------------------------------------------------------------------
.try_cdrom:
    mov si, msg_boot_cdrom
    call boot_print_string

    ; Call El Torito boot from disk.asm
    ; DL = drive number, loads boot image to 0x7C00
    call el_torito_boot
    jc .boot_next_device        ; Failed — try next device

    ; El Torito loaded successfully — jump to boot code
    mov dl, 0xE0                ; CD-ROM drive number
    jmp BOOT_SEG:BOOT_OFF

; ---------------------------------------------------------------------------
; Boot from HDD (MBR)
; ---------------------------------------------------------------------------
.try_hdd:
    mov si, msg_boot_hdd
    call boot_print_string

    ; Read MBR (LBA 0) to 0x0000:0x7C00 using INT 0x13 AH=0x42
    push dx                     ; Save drive number

    ; Set up Disk Address Packet on stack
    mov si, .dap
    mov byte [si], 0x10         ; DAP size
    mov byte [si + 1], 0x00     ; Reserved
    mov word [si + 2], 1        ; Sector count
    mov word [si + 4], BOOT_OFF ; Buffer offset
    mov word [si + 6], BOOT_SEG ; Buffer segment
    mov dword [si + 8], 0       ; LBA low (sector 0)
    mov dword [si + 12], 0      ; LBA high

    pop dx                      ; Restore drive number
    mov ah, 0x42                ; Extended read
    int 0x13
    jc .boot_next_device        ; Read failed

    ; Verify boot signature at 0x7C00 + 0x1FE
    cmp word [BOOT_OFF + MBR_SIG_OFFSET], BOOT_SIG
    jne .boot_next_device       ; No boot signature

    ; Jump to MBR
    ; DL already set to drive number
    jmp BOOT_SEG:BOOT_OFF

; Disk Address Packet (16 bytes, must be in data area)
.dap:
    db 0x10                     ; Size of packet
    db 0x00                     ; Reserved
    dw 0x0001                   ; Number of sectors
    dw BOOT_OFF                 ; Buffer offset
    dw BOOT_SEG                 ; Buffer segment
    dd 0x00000000               ; LBA low
    dd 0x00000000               ; LBA high

; ---------------------------------------------------------------------------
; PXE Boot (stub — not implemented)
; ---------------------------------------------------------------------------
.try_pxe:
    mov si, msg_no_pxe
    call boot_print_string
    ; Fall through to next device or failure

.boot_next_device:
    ; In auto-boot mode, the scan loops handle fallthrough
    ; In menu mode, go to failure
    jmp .boot_failure

; ---------------------------------------------------------------------------
; Boot Failure — no bootable device found
; ---------------------------------------------------------------------------
.boot_failure:
    mov si, msg_boot_fail
    call boot_print_string

    ; Wait for any key
    mov ah, 0x00
    int 0x16

    ; Jump to reset vector
    jmp 0xFFFF:0x0000

; ---------------------------------------------------------------------------
; boot_print_string — Print null-terminated string at DS:SI via INT 0x10
; ---------------------------------------------------------------------------
boot_print_string:
    push ax
    push si
.print_loop:
    lodsb
    test al, al
    jz .print_done
    mov ah, 0x0E
    mov bx, 0x0007              ; Page 0, light gray
    int 0x10
    jmp .print_loop
.print_done:
    pop si
    pop ax
    ret

; ===========================================================================
; String Data
; ===========================================================================

msg_hdd_found:
    db '  HDD:      QuantaVirt Virtual Disk', 0x0D, 0x0A, 0

msg_cdrom_found:
    db '  CD-ROM:   ATAPI DVD-ROM', 0x0D, 0x0A, 0

msg_pxe_found:
    db '  Network:  PXE Boot ROM detected', 0x0D, 0x0A, 0

msg_menu_header:
    db 0x0D, 0x0A
    db '                Dyber QuantaVirt Boot Menu', 0x0D, 0x0A
    db '   =============================================', 0x0D, 0x0A
    db 0x0D, 0x0A, 0

msg_menu_indent:
    db '    ', 0

msg_dev_cdrom:
    db 'CD-ROM:   ATAPI DVD-ROM', 0x0D, 0x0A, 0

msg_dev_hdd:
    db 'HDD:      QuantaVirt Virtual Disk', 0x0D, 0x0A, 0

msg_dev_pxe:
    db 'Network:  PXE Boot', 0x0D, 0x0A, 0

msg_menu_prompt:
    db 0x0D, 0x0A
    db '    Press 1-9 to select boot device', 0x0D, 0x0A
    db '    Press Enter for default boot order', 0x0D, 0x0A
    db 0x0D, 0x0A
    db '    > ', 0

msg_boot_cdrom:
    db '  Booting from CD-ROM...', 0x0D, 0x0A, 0

msg_boot_hdd:
    db '  Booting from HDD...', 0x0D, 0x0A, 0

msg_no_pxe:
    db '  No PXE ROM found.', 0x0D, 0x0A, 0

msg_no_boot_dev:
    db '  No boot devices detected.', 0x0D, 0x0A, 0

msg_boot_fail:
    db 0x0D, 0x0A
    db '  No bootable device found.', 0x0D, 0x0A
    db '  Press any key to reboot...', 0x0D, 0x0A, 0
