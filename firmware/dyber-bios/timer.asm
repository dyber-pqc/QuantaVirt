; ===========================================================================
; Dyber QuantaVirt BIOS — Timer/RTC Services (INT 0x1A)
; File: firmware/dyber-bios/timer.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================

[BITS 16]

; ---------------------------------------------------------------------------
; BDA Timer Locations
; ---------------------------------------------------------------------------
%define BDA_SEG             0x0040
%define BDA_TICK_LOW        0x006C  ; Low word of tick count
%define BDA_TICK_HIGH       0x006E  ; High word of tick count
%define BDA_MIDNIGHT_FLAG   0x0070  ; Midnight rollover flag

; Ticks per day: 18.2065 Hz * 86400 sec = 1,573,040 = 0x1800B0
%define TICKS_PER_DAY_LOW   0x00B0
%define TICKS_PER_DAY_HIGH  0x0018

; CMOS RTC ports
%define CMOS_ADDR           0x70
%define CMOS_DATA           0x71

; ---------------------------------------------------------------------------
; INT 0x08 — Timer Tick Handler (IRQ 0, ~18.2 Hz)
; ---------------------------------------------------------------------------
int08_handler:
    push ax
    push ds

    ; Point DS to BDA segment
    mov ax, BDA_SEG
    mov ds, ax

    ; Increment 32-bit tick count (low word first)
    add word [BDA_TICK_LOW], 1
    adc word [BDA_TICK_HIGH], 0

    ; Check for midnight rollover (tick count >= 0x001800B0)
    cmp word [BDA_TICK_HIGH], TICKS_PER_DAY_HIGH
    jb .no_rollover
    ja .do_rollover
    cmp word [BDA_TICK_LOW], TICKS_PER_DAY_LOW
    jb .no_rollover

.do_rollover:
    ; Reset tick count to 0 and set midnight flag
    mov word [BDA_TICK_LOW], 0
    mov word [BDA_TICK_HIGH], 0
    mov byte [BDA_MIDNIGHT_FLAG], 1

.no_rollover:
    ; Call user timer hook (INT 0x1C)
    int 0x1C

    ; Send EOI to master PIC
    mov al, 0x20
    out 0x20, al

    pop ds
    pop ax
    iret

; ---------------------------------------------------------------------------
; INT 0x1C — User Timer Hook (default: just return)
; ---------------------------------------------------------------------------
int1c_handler:
    iret

; ---------------------------------------------------------------------------
; INT 0x1A — Time/Date BIOS Services
; ---------------------------------------------------------------------------
int1a_handler:
    cmp ah, 0x00
    je .int1a_get_time
    cmp ah, 0x01
    je .int1a_set_time
    cmp ah, 0x02
    je .int1a_read_rtc_time
    cmp ah, 0x04
    je .int1a_read_rtc_date

    ; Check for PCI BIOS calls (AH=0xB1) — forward to PCI handler
    cmp ah, 0xB1
    je int1a_pci_dispatch

    ; Unknown function — set carry and return
    stc
    iret

; ---------------------------------------------------------------------------
; AH=0x00 — Get System Time
;   Returns: CX:DX = tick count (CX=high, DX=low)
;            AL = midnight rollover flag (cleared after read)
; ---------------------------------------------------------------------------
.int1a_get_time:
    push ds
    push bx

    mov bx, BDA_SEG
    mov ds, bx

    ; Read tick count
    mov dx, [BDA_TICK_LOW]
    mov cx, [BDA_TICK_HIGH]

    ; Read and clear midnight flag
    mov al, [BDA_MIDNIGHT_FLAG]
    mov byte [BDA_MIDNIGHT_FLAG], 0

    pop bx
    pop ds
    iret

; ---------------------------------------------------------------------------
; AH=0x01 — Set System Time
;   Input: CX:DX = tick count (CX=high, DX=low)
; ---------------------------------------------------------------------------
.int1a_set_time:
    push ds
    push bx

    mov bx, BDA_SEG
    mov ds, bx

    mov [BDA_TICK_LOW], dx
    mov [BDA_TICK_HIGH], cx
    mov byte [BDA_MIDNIGHT_FLAG], 0

    pop bx
    pop ds
    iret

; ---------------------------------------------------------------------------
; AH=0x02 — Read RTC Time
;   Returns: CH=hours, CL=minutes, DH=seconds (all BCD)
;            CF clear on success
; ---------------------------------------------------------------------------
.int1a_read_rtc_time:
    push ax

    ; Wait for CMOS update-in-progress to clear
    call .cmos_wait_uip

    ; Read seconds (register 0x00)
    mov al, 0x00
    out CMOS_ADDR, al
    in al, CMOS_DATA
    mov dh, al                  ; DH = seconds (BCD)

    ; Read minutes (register 0x02)
    mov al, 0x02
    out CMOS_ADDR, al
    in al, CMOS_DATA
    mov cl, al                  ; CL = minutes (BCD)

    ; Read hours (register 0x04)
    mov al, 0x04
    out CMOS_ADDR, al
    in al, CMOS_DATA
    mov ch, al                  ; CH = hours (BCD)

    pop ax
    mov dl, 0                   ; DL = daylight saving (0 = unknown)
    clc                         ; Success
    iret

; ---------------------------------------------------------------------------
; AH=0x04 — Read RTC Date
;   Returns: CH=century, CL=year, DH=month, DL=day (all BCD)
;            CF clear on success
; ---------------------------------------------------------------------------
.int1a_read_rtc_date:
    push ax

    ; Wait for CMOS update-in-progress to clear
    call .cmos_wait_uip

    ; Read day of month (register 0x07)
    mov al, 0x07
    out CMOS_ADDR, al
    in al, CMOS_DATA
    mov dl, al                  ; DL = day (BCD)

    ; Read month (register 0x08)
    mov al, 0x08
    out CMOS_ADDR, al
    in al, CMOS_DATA
    mov dh, al                  ; DH = month (BCD)

    ; Read year (register 0x09)
    mov al, 0x09
    out CMOS_ADDR, al
    in al, CMOS_DATA
    mov cl, al                  ; CL = year (BCD)

    ; Read century (register 0x32)
    mov al, 0x32
    out CMOS_ADDR, al
    in al, CMOS_DATA
    mov ch, al                  ; CH = century (BCD)

    pop ax
    clc                         ; Success
    iret

; ---------------------------------------------------------------------------
; .cmos_wait_uip — Wait until CMOS update-in-progress bit is clear
;   Register 0x0A, bit 7 = UIP
; ---------------------------------------------------------------------------
.cmos_wait_uip:
    push ax
.uip_loop:
    mov al, 0x0A
    out CMOS_ADDR, al
    in al, CMOS_DATA
    test al, 0x80               ; Bit 7 = update in progress
    jnz .uip_loop
    pop ax
    ret
