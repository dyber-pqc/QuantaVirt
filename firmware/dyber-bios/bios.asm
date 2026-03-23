; ===========================================================================
; Dyber QuantaVirt BIOS -- Custom Legacy BIOS Firmware
; File: firmware/dyber-bios/bios.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
;
; 256KB (0x40000) legacy x86 BIOS ROM image.
; Assembled with:  nasm -f bin -o bios.bin bios.asm
;
; Memory map assumed at runtime:
;   0x00000 - 0x003FF  Interrupt Vector Table (IVT)
;   0x00400 - 0x004FF  BIOS Data Area (BDA)
;   0x00500 - 0x07BFF  Free conventional memory
;   0x07C00 - 0x07DFF  Boot-sector load area
;   0x07E00 - 0x9FFFF  Free conventional memory (up to 640K)
;   0xA0000 - 0xBFFFF  Video memory
;   0xC0000 - 0xFFFFF  ROM area (this BIOS mapped at top)
;
; The ROM occupies the last 256KB of the 4GB address space.
; Physical 0xFFFC0000 - 0xFFFFFFFF  (or aliased at 0xF0000-0xFFFFF
; for legacy real-mode access).
;
; For QEMU: -bios bios.bin  (loads at top of 4GB, reset vector at
; 0xFFFFFFF0 which maps to ROM offset 0x3FFF0).
; ===========================================================================

[BITS 16]
[ORG 0]

; ===========================================================================
; ROM start -- first 16 bytes hold a magic identifier
; ===========================================================================
rom_start:
    db 'DYBR'              ; Magic identifier
    db 0x01, 0x00, 0x00    ; Version 1.0.0
    db 0x00                ; Reserved
    dw 0x0000              ; ROM extra offset (unused)
    dw 0x0000              ; Reserved
    dd 0x00000000          ; Reserved

; ===========================================================================
; Include sub-modules
;
; Each module provides its own interrupt handler entry points and
; helper routines.  The symbols they export are referenced below in
; the IVT setup and POST flow.
;
;   video.asm    -> int10_handler
;   disk.asm     -> int13_handler, el_torito_boot
;   system.asm   -> int15_handler, detect_memory
;   keyboard.asm -> int09_handler (IRQ 1), int16_handler
;   timer.asm    -> int08_handler (IRQ 0), int1a_handler, int1c_handler
;   boot.asm     -> int19_handler, boot_detect_devices, boot_print_string
;   pci.asm      -> pci_scan_bus, int1a_pci_dispatch
; ===========================================================================
%include "video.asm"
%include "disk.asm"
%include "system.asm"
%include "keyboard.asm"
%include "timer.asm"
%include "boot.asm"
%include "pci.asm"

; ===========================================================================
;                       POST -- Power-On Self-Test
; ===========================================================================
; Entry point after CPU reset.  The reset vector at offset 0x3FFF0
; far-jumps here.
; ===========================================================================
post_entry:
    cli                         ; Disable interrupts during POST
    cld                         ; Clear direction flag (forward string ops)

    ; ----- Set up temporary stack at 0x0000:0x7C00 -----
    xor ax, ax
    mov ss, ax
    mov sp, 0x7C00

    ; ----- Set DS = 0 for IVT / general access -----
    xor ax, ax
    mov ds, ax

    ; ----- Initialize BIOS Data Area (BDA) -----
    call bda_init

    ; ----- Set up Interrupt Vector Table (IVT) -----
    call ivt_init

    ; ----- Initialize the 8259A PIC -----
    call pic_init

    ; ----- Initialize the 8254 PIT -- channel 0 at 18.2 Hz -----
    call pit_init

    ; ----- Enable A20 gate -----
    call a20_enable

    ; ----- Initialize video (set mode 3, clear screen) -----
    mov ax, 0x0003              ; AH=0x00, AL=0x03
    int 0x10

    ; ----- Detect memory size -----
    call detect_memory

    ; Read total MB for banner display
    ; detect_memory stores KB-above-1MB at 0x7E14 (MEM_SIZE_ABOVE1M)
    ; Total MB = (KB_above_1MB / 1024) + 1
    xor eax, eax
    mov ax, 0x0000
    mov ds, ax
    mov eax, [ds:0x7E14]        ; KB above 1MB
    shr eax, 10                 ; / 1024 -> MB above 1MB
    inc eax                     ; + 1 MB conventional
    mov [mem_total_mb], ax

    ; Also store conventional memory in BDA
    push es
    mov ax, 0x0040
    mov es, ax
    mov word [es:0x0013], 640
    pop es

    ; Restore DS
    xor ax, ax
    mov ds, ax

    ; ----- Display POST banner -----
    call post_banner

    ; ----- Detect boot devices (IDE scan) -----
    call boot_detect_devices

    ; ----- Initialize PCI bus (scan for devices) -----
    call pci_scan_bus

    ; ----- Enable interrupts -----
    sti

    ; ----- Wait briefly for F12 (boot menu) -----
    call post_wait_key

    ; ----- Check F12 flag before bootstrap -----
    call boot_check_f12

    ; ----- Attempt bootstrap -----
    int 0x19                    ; Bootstrap loader


; ===========================================================================
;                 BIOS Data Area Initialization
; ===========================================================================
bda_init:
    push es
    push di
    push cx
    push ax

    ; Point ES:DI to BDA at segment 0x0040
    mov ax, 0x0040
    mov es, ax
    xor di, di

    ; Zero out entire BDA (256 bytes)
    mov cx, 128                 ; 128 words = 256 bytes
    xor ax, ax
    rep stosw

    ; Initialize key BDA fields
    mov ax, 0x0040
    mov es, ax

    ; Equipment list (keyboard present, 80x25 color, 1 floppy)
    mov word [es:0x0010], 0x4021

    ; Memory size in KB (640K conventional -- will be updated later)
    mov word [es:0x0013], 640

    ; Keyboard buffer head and tail pointers
    mov word [es:0x001A], 0x001E    ; Buffer head
    mov word [es:0x001C], 0x001E    ; Buffer tail
    ; Keyboard buffer start / end
    mov word [es:0x0080], 0x001E    ; Buffer start offset
    mov word [es:0x0082], 0x003E    ; Buffer end offset

    ; Video mode = 3 (80x25 color text)
    mov byte [es:0x0049], 0x03
    ; Number of columns
    mov word [es:0x004A], 80
    ; Video page size
    mov word [es:0x004C], 0x1000    ; 4096 bytes per page
    ; Active display page
    mov byte [es:0x0062], 0x00
    ; Cursor positions for 8 pages (row, col) -- all zero (already zeroed)
    ; Cursor shape (start=6, end=7 -- block cursor)
    mov word [es:0x0060], 0x0607
    ; Video port base
    mov word [es:0x0063], 0x03D4
    ; CRT mode control register
    mov byte [es:0x0065], 0x29
    ; Color palette
    mov byte [es:0x0066], 0x30

    ; Number of hard disks (detected later)
    mov byte [es:0x0075], 0x00

    ; Timer tick count (midnight counter at 0x046C)
    mov dword [es:0x006C], 0
    ; Midnight flag
    mov byte [es:0x0070], 0

    pop ax
    pop cx
    pop di
    pop es
    ret


; ===========================================================================
;              Interrupt Vector Table Initialization
; ===========================================================================
; Install all interrupt service routine addresses into the IVT at
; 0x0000:0x0000.  Each entry is 4 bytes: offset (word), segment (word).
;
; Handler symbols are defined in the included module files:
;   int08_handler   (timer.asm)     int09_handler   (keyboard.asm)
;   int10_handler   (video.asm)     int13_handler   (disk.asm)
;   int15_handler   (system.asm)    int16_handler   (keyboard.asm)
;   int19_handler   (boot.asm)      int1a_handler   (timer.asm)
;   int1c_handler   (timer.asm)
; ===========================================================================
ivt_init:
    push es
    push di
    push cx
    push ax

    xor ax, ax
    mov es, ax                  ; ES = 0x0000 (IVT segment)

    ; ----- First, fill all 256 vectors with a dummy handler -----
    xor di, di
    mov cx, 256
.fill_default:
    mov word [es:di], isr_default   ; Offset
    mov word [es:di+2], cs          ; Segment (ROM segment)
    add di, 4
    loop .fill_default

    ; ----- Install specific interrupt handlers -----

    ; INT 0x00 -- Divide by zero
    mov word [es:0x00*4], isr_divzero
    mov word [es:0x00*4+2], cs

    ; INT 0x08 -- IRQ 0: Timer tick (from timer.asm)
    mov word [es:0x08*4], int08_handler
    mov word [es:0x08*4+2], cs

    ; INT 0x09 -- IRQ 1: Keyboard (from keyboard.asm)
    mov word [es:0x09*4], int09_handler
    mov word [es:0x09*4+2], cs

    ; INT 0x10 -- Video services (from video.asm)
    mov word [es:0x10*4], int10_handler
    mov word [es:0x10*4+2], cs

    ; INT 0x11 -- Equipment list
    mov word [es:0x11*4], int11_handler
    mov word [es:0x11*4+2], cs

    ; INT 0x12 -- Memory size
    mov word [es:0x12*4], int12_handler
    mov word [es:0x12*4+2], cs

    ; INT 0x13 -- Disk services (from disk.asm)
    mov word [es:0x13*4], int13_handler
    mov word [es:0x13*4+2], cs

    ; INT 0x14 -- Serial port services (stub)
    mov word [es:0x14*4], isr_default
    mov word [es:0x14*4+2], cs

    ; INT 0x15 -- System services (from system.asm)
    mov word [es:0x15*4], int15_handler
    mov word [es:0x15*4+2], cs

    ; INT 0x16 -- Keyboard services (from keyboard.asm)
    mov word [es:0x16*4], int16_handler
    mov word [es:0x16*4+2], cs

    ; INT 0x17 -- Printer services (stub)
    mov word [es:0x17*4], isr_default
    mov word [es:0x17*4+2], cs

    ; INT 0x19 -- Bootstrap loader (from boot.asm)
    mov word [es:0x19*4], int19_handler
    mov word [es:0x19*4+2], cs

    ; INT 0x1A -- Time/date + PCI BIOS (from timer.asm)
    mov word [es:0x1A*4], int1a_handler
    mov word [es:0x1A*4+2], cs

    ; INT 0x1C -- User timer tick hook (from timer.asm)
    mov word [es:0x1C*4], int1c_handler
    mov word [es:0x1C*4+2], cs

    ; INT 0x70 -- IRQ 8: RTC
    mov word [es:0x70*4], isr_rtc
    mov word [es:0x70*4+2], cs

    ; INT 0x74 -- IRQ 12: PS/2 mouse (stub)
    mov word [es:0x74*4], isr_default_slave
    mov word [es:0x74*4+2], cs

    ; INT 0x76 -- IRQ 14: Primary IDE
    mov word [es:0x76*4], isr_default_slave
    mov word [es:0x76*4+2], cs

    ; INT 0x77 -- IRQ 15: Secondary IDE
    mov word [es:0x77*4], isr_default_slave
    mov word [es:0x77*4+2], cs

    pop ax
    pop cx
    pop di
    pop es
    ret


; ===========================================================================
;           8259A Programmable Interrupt Controller Init
; ===========================================================================
; Remap IRQ 0-7  to INT 0x08-0x0F  (master PIC)
; Remap IRQ 8-15 to INT 0x70-0x77  (slave PIC)
; ===========================================================================
pic_init:
    push ax

    ; ----- Master PIC (ports 0x20, 0x21) -----
    mov al, 0x11            ; ICW1: edge-triggered, cascade, ICW4 needed
    out 0x20, al
    jmp short $+2           ; I/O delay
    mov al, 0x08            ; ICW2: vector offset = 0x08 (IRQ 0 -> INT 0x08)
    out 0x21, al
    jmp short $+2
    mov al, 0x04            ; ICW3: slave on IRQ 2
    out 0x21, al
    jmp short $+2
    mov al, 0x01            ; ICW4: 8086 mode, normal EOI
    out 0x21, al
    jmp short $+2

    ; ----- Slave PIC (ports 0xA0, 0xA1) -----
    mov al, 0x11            ; ICW1
    out 0xA0, al
    jmp short $+2
    mov al, 0x70            ; ICW2: vector offset = 0x70 (IRQ 8 -> INT 0x70)
    out 0xA1, al
    jmp short $+2
    mov al, 0x02            ; ICW3: cascade identity (slave ID 2)
    out 0xA1, al
    jmp short $+2
    mov al, 0x01            ; ICW4: 8086 mode
    out 0xA1, al
    jmp short $+2

    ; ----- Unmask all IRQs on both PICs -----
    mov al, 0x00            ; All IRQs enabled
    out 0x21, al
    jmp short $+2
    mov al, 0x00
    out 0xA1, al

    pop ax
    ret


; ===========================================================================
;          8254 Programmable Interval Timer Init
; ===========================================================================
; Channel 0: mode 3 (square wave), rate generator
; Divisor = 65536 (0x0000 = 65536) -> 1193182/65536 ~= 18.2 Hz
; ===========================================================================
pit_init:
    push ax

    ; Channel 0, access mode lobyte/hibyte, mode 3, binary
    mov al, 0x36            ; 00 11 011 0 = ch0, lo/hi, mode 3, binary
    out 0x43, al
    jmp short $+2

    ; Divisor = 0 (which means 65536)
    mov al, 0x00            ; Low byte of divisor
    out 0x40, al
    jmp short $+2
    mov al, 0x00            ; High byte of divisor
    out 0x40, al

    pop ax
    ret


; ===========================================================================
;                    A20 Gate Enable
; ===========================================================================
; Try fast A20 first (port 0x92), then fall back to keyboard controller.
; ===========================================================================
a20_enable:
    push ax

    ; ----- Method 1: Fast A20 via port 0x92 -----
    in al, 0x92
    test al, 0x02           ; Already enabled?
    jnz .a20_done
    or al, 0x02             ; Set A20 enable bit
    and al, 0xFE            ; Make sure bit 0 (reset) is clear!
    out 0x92, al

    ; Verify A20 is enabled
    call a20_check
    jnz .a20_done

    ; ----- Method 2: Keyboard controller (port 0x64/0x60) -----
    call .kbc_wait_input
    mov al, 0xAD            ; Disable keyboard
    out 0x64, al
    call .kbc_wait_input
    mov al, 0xD0            ; Read output port
    out 0x64, al
    call .kbc_wait_output
    in al, 0x60
    push ax
    call .kbc_wait_input
    mov al, 0xD1            ; Write output port
    out 0x64, al
    call .kbc_wait_input
    pop ax
    or al, 0x02             ; Set A20 bit
    out 0x60, al
    call .kbc_wait_input
    mov al, 0xAE            ; Re-enable keyboard
    out 0x64, al
    call .kbc_wait_input

.a20_done:
    pop ax
    ret

; Wait for keyboard controller input buffer to be empty
.kbc_wait_input:
    in al, 0x64
    test al, 0x02
    jnz .kbc_wait_input
    ret

; Wait for keyboard controller output buffer to be full
.kbc_wait_output:
    in al, 0x64
    test al, 0x01
    jz .kbc_wait_output
    ret


; ===========================================================================
;                    A20 Line Check
; ===========================================================================
; Returns ZF=0 if A20 is enabled, ZF=1 if disabled.
; Tests by comparing words at 0x0000:0x0500 and 0xFFFF:0x0510
; (which alias if A20 is off).
; ===========================================================================
a20_check:
    push ds
    push es
    push si
    push di
    push ax

    xor ax, ax
    mov ds, ax
    mov si, 0x0500

    mov ax, 0xFFFF
    mov es, ax
    mov di, 0x0510

    ; Save original values
    mov al, [ds:si]
    push ax
    mov al, [es:di]
    push ax

    ; Write test patterns
    mov byte [ds:si], 0x00
    mov byte [es:di], 0xFF

    ; If A20 is disabled, the write to 0xFFFF:0x0510 (=0x100500)
    ; wraps to 0x00500, overwriting our 0x00.
    cmp byte [ds:si], 0xFF  ; ZF=1 means A20 is off

    ; Restore original values
    pop ax
    mov [es:di], al
    pop ax
    mov [ds:si], al

    pop ax
    pop di
    pop si
    pop es
    pop ds
    ret


; ===========================================================================
;                    POST Banner Display
; ===========================================================================
post_banner:
    push si
    push ax
    push bx
    push dx

    ; Set cursor to top-left
    mov ah, 0x02
    xor bh, bh
    xor dx, dx              ; Row 0, Col 0
    int 0x10

    ; Print the banner strings
    mov si, banner_line1
    call print_string
    mov si, banner_line2
    call print_string
    mov si, banner_line3
    call print_string
    mov si, banner_line4
    call print_string
    mov si, banner_line5
    call print_string
    mov si, banner_line6
    call print_string
    mov si, banner_blank
    call print_string
    mov si, banner_subtitle
    call print_string
    mov si, banner_copyright
    call print_string
    mov si, banner_version
    call print_string
    mov si, banner_blank
    call print_string

    ; Print memory line with actual detected size
    mov si, banner_mem_prefix
    call print_string

    ; Print memory size as decimal number
    mov ax, [mem_total_mb]
    call print_decimal

    mov si, banner_mem_suffix
    call print_string

    mov si, banner_cpu
    call print_string
    mov si, banner_pqc
    call print_string
    mov si, banner_blank
    call print_string
    mov si, banner_f12
    call print_string

    pop dx
    pop bx
    pop ax
    pop si
    ret

; Storage for detected total memory in MB
mem_total_mb:   dw 0


; ===========================================================================
;             String printing utility (null-terminated)
; ===========================================================================
; DS:SI = pointer to null-terminated string
; Uses INT 0x10 AH=0x0E (teletype output)
; ===========================================================================
print_string:
    push ax
    push bx
    push si
.loop:
    lodsb                   ; AL = [DS:SI], SI++
    or al, al              ; Null terminator?
    jz .done
    mov ah, 0x0E           ; Teletype output
    mov bx, 0x0007         ; Page 0, attribute white-on-black
    int 0x10
    jmp .loop
.done:
    pop si
    pop bx
    pop ax
    ret


; ===========================================================================
;          Print 16-bit unsigned decimal number in AX
; ===========================================================================
print_decimal:
    push ax
    push bx
    push cx
    push dx

    xor cx, cx              ; Digit counter
    mov bx, 10
.divide:
    xor dx, dx
    div bx                  ; AX = AX / 10, DX = remainder
    push dx                 ; Save digit
    inc cx
    or ax, ax
    jnz .divide

.print_digits:
    pop dx
    add dl, '0'
    mov ah, 0x0E
    mov al, dl
    mov bx, 0x0007
    int 0x10
    loop .print_digits

    pop dx
    pop cx
    pop bx
    pop ax
    ret


; ===========================================================================
;                POST Key Wait (F12 for boot menu)
; ===========================================================================
; Wait ~3 seconds for keypress.  If F12 is pressed, set the flag in
; boot.asm's boot_f12_pressed variable.
; ===========================================================================
post_wait_key:
    push ax
    push cx
    push dx
    push es

    mov ax, 0x0040
    mov es, ax

    ; Read current tick count
    mov dx, [es:0x006C]     ; Low word of tick count
    add dx, 55              ; ~3 seconds (18.2 ticks/sec * 3)

.wait_loop:
    ; Check if a key is available
    mov ah, 0x01
    int 0x16
    jz .no_key

    ; Read the key
    mov ah, 0x00
    int 0x16

    ; Check for F12 (scan code 0x86 extended or 0x58)
    cmp ah, 0x86
    je .got_f12
    cmp ah, 0x58
    je .got_f12

    ; Other key pressed -- continue to boot
    jmp .wait_done

.no_key:
    ; Check timeout
    mov ax, [es:0x006C]
    cmp ax, dx
    jb .wait_loop

.wait_done:
    pop es
    pop dx
    pop cx
    pop ax
    ret

.got_f12:
    ; Set F12 flag for boot.asm
    mov byte [boot_f12_pressed], 1
    jmp .wait_done


; ===========================================================================
;                Default Interrupt Handlers
; ===========================================================================

; Default handler -- does nothing, sends EOI to master PIC
isr_default:
    push ax
    mov al, 0x20            ; Send EOI to master PIC
    out 0x20, al
    pop ax
    iret

; Default handler for slave PIC IRQs (need EOI to both PICs)
isr_default_slave:
    push ax
    mov al, 0x20
    out 0xA0, al            ; EOI to slave
    mov al, 0x20
    out 0x20, al            ; EOI to master
    pop ax
    iret

; Divide-by-zero exception handler
isr_divzero:
    push si
    push ax
    push bx
    mov si, msg_divzero
    call print_string
    pop bx
    pop ax
    pop si
    iret


; ===========================================================================
;           IRQ 8 -- RTC Interrupt Handler (INT 0x70)
; ===========================================================================
isr_rtc:
    push ax

    ; Read RTC register C to acknowledge the interrupt
    mov al, 0x0C
    out 0x70, al
    jmp short $+2
    in al, 0x71

    ; Send EOI to slave and master PIC
    mov al, 0x20
    out 0xA0, al
    mov al, 0x20
    out 0x20, al

    pop ax
    iret


; ===========================================================================
;                INT 0x11 -- Equipment List
; ===========================================================================
int11_handler:
    push ds
    mov ax, 0x0040
    mov ds, ax
    mov ax, [0x0010]            ; Equipment word from BDA
    pop ds
    iret


; ===========================================================================
;                INT 0x12 -- Memory Size
; ===========================================================================
int12_handler:
    push ds
    mov ax, 0x0040
    mov ds, ax
    mov ax, [0x0013]            ; Memory size in KB from BDA
    pop ds
    iret


; ===========================================================================
;                    POST Banner Strings
; ===========================================================================
; ASCII art formatted for 80-column VGA text mode display.
; Each line is null-terminated and includes CR+LF.
; ===========================================================================

banner_line1:
    db "   ____        _                   ___                  _        __"
    db "     ___      _", 0x0D, 0x0A, 0

banner_line2:
    db "  |  _ \ _   _| |__   ___ _ __   / _ \ _   _  __ _ _ _| |_ __ _"
    db " \ \   / (_)_ __| |_", 0x0D, 0x0A, 0

banner_line3:
    db "  | | | | | | | '_ \ / _ \ '__| | | | | | | |/ _` | ' \  _/ _`"
    db " | \ \ / /| | '__| __|", 0x0D, 0x0A, 0

banner_line4:
    db "  | |_| | |_| | |_) |  __/ |    | |_| | |_| | (_| | | | || (_|"
    db " |  \ V / | | |  | |_", 0x0D, 0x0A, 0

banner_line5:
    db "  |____/ \__, |_.__/ \___|_|     \__\_\\__,_|\__,_|_| |_|\__\__"
    db ",_|  \_/  |_|_|   \__|", 0x0D, 0x0A, 0

banner_line6:
    db "         |___/", 0x0D, 0x0A, 0

banner_blank:
    db 0x0D, 0x0A, 0

banner_subtitle:
    db "  Post-Quantum Cryptographic Virtual Machine BIOS", 0x0D, 0x0A, 0

banner_copyright:
    db "  Copyright (c) 2024 Dyber, Inc. (dyber.org)", 0x0D, 0x0A, 0

banner_version:
    db "  BIOS Version 1.0.0", 0x0D, 0x0A, 0

banner_mem_prefix:
    db "  Memory: ", 0

banner_mem_suffix:
    db " MB OK", 0x0D, 0x0A, 0

banner_cpu:
    db "  CPU: x86_64 Protected Mode", 0x0D, 0x0A, 0

banner_pqc:
    db "  PQC: ML-KEM-768 / ML-DSA-65 Ready", 0x0D, 0x0A, 0

banner_f12:
    db "  Press F12 for Boot Menu...", 0x0D, 0x0A, 0

msg_divzero:
    db 0x0D, 0x0A, "*** DIVIDE BY ZERO ***", 0x0D, 0x0A, 0


; ===========================================================================
;                 Padding and Reset Vector
; ===========================================================================
; Pad the ROM image to exactly 256KB (0x40000 bytes).
; The reset vector is at offset 0x3FFF0 which maps to physical 0xFFFFFFF0.
; It must contain a far jump to the POST entry point.
; ===========================================================================

; Pad with 0xFF up to the reset vector location
times (0x3FFF0 - ($ - $$)) db 0xFF

; Reset vector (16 bytes at end of ROM)
reset_vector:
    jmp 0xF000:post_entry       ; Far jump to POST routine (5 bytes)
    db '03/23/26'               ; BIOS date string (8 bytes)
    db 0x00                     ; System model ID
    db 0xFF                     ; Checksum placeholder
    db 0x00                     ; Pad to 16 bytes

; ===========================================================================
; End of BIOS ROM image -- total size must be exactly 0x40000 (262144) bytes
; ===========================================================================
