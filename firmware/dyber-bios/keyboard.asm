; ===========================================================================
; Dyber QuantaVirt BIOS — Keyboard Services (INT 0x16)
; File: firmware/dyber-bios/keyboard.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================

[BITS 16]

; ---------------------------------------------------------------------------
; BDA Keyboard Locations
; ---------------------------------------------------------------------------
%define BDA_SEG         0x0040
%define BDA_KBD_FLAGS   0x0017      ; Shift/modifier flags byte
%define BDA_KBD_BUF_HEAD 0x001A    ; Keyboard buffer head pointer
%define BDA_KBD_BUF_TAIL 0x001C    ; Keyboard buffer tail pointer
%define BDA_KBD_BUF_START 0x001E   ; Keyboard buffer start (16 words)
%define BDA_KBD_BUF_END   0x003E   ; Keyboard buffer end (exclusive)

; Shift flag bits in BDA 0x0417
%define FLAG_RSHIFT     0x01
%define FLAG_LSHIFT     0x02
%define FLAG_CTRL       0x04
%define FLAG_ALT        0x08
%define FLAG_SCROLLLOCK 0x10
%define FLAG_NUMLOCK    0x20
%define FLAG_CAPSLOCK   0x40
%define FLAG_INSERT     0x80

; ---------------------------------------------------------------------------
; INT 0x09 — Keyboard IRQ Handler (IRQ 1)
; ---------------------------------------------------------------------------
int09_handler:
    push ax
    push bx
    push ds

    ; Point DS to BDA segment
    mov ax, BDA_SEG
    mov ds, ax

    ; Read scancode from keyboard controller
    in al, 0x60

    ; Check for key release (break code: bit 7 set)
    test al, 0x80
    jnz .break_code

    ; --- Make code (key press) ---
    ; Check for modifier keys first
    cmp al, 0x2A                ; Left Shift press
    je .lshift_down
    cmp al, 0x36                ; Right Shift press
    je .rshift_down
    cmp al, 0x1D                ; Ctrl press
    je .ctrl_down
    cmp al, 0x38                ; Alt press
    je .alt_down
    cmp al, 0x3A                ; CapsLock press (toggle)
    je .capslock_toggle

    ; Regular key — translate scancode to ASCII and buffer it
    call .translate_and_buffer
    jmp .send_eoi

.lshift_down:
    or byte [BDA_KBD_FLAGS], FLAG_LSHIFT
    jmp .send_eoi

.rshift_down:
    or byte [BDA_KBD_FLAGS], FLAG_RSHIFT
    jmp .send_eoi

.ctrl_down:
    or byte [BDA_KBD_FLAGS], FLAG_CTRL
    jmp .send_eoi

.alt_down:
    or byte [BDA_KBD_FLAGS], FLAG_ALT
    jmp .send_eoi

.capslock_toggle:
    xor byte [BDA_KBD_FLAGS], FLAG_CAPSLOCK
    jmp .send_eoi

    ; --- Break code (key release) ---
.break_code:
    and al, 0x7F                ; Strip break bit to get scancode

    cmp al, 0x2A                ; Left Shift release
    je .lshift_up
    cmp al, 0x36                ; Right Shift release
    je .rshift_up
    cmp al, 0x1D                ; Ctrl release
    je .ctrl_up
    cmp al, 0x38                ; Alt release
    je .alt_up
    jmp .send_eoi               ; Other break codes — ignore

.lshift_up:
    and byte [BDA_KBD_FLAGS], ~FLAG_LSHIFT
    jmp .send_eoi

.rshift_up:
    and byte [BDA_KBD_FLAGS], ~FLAG_RSHIFT
    jmp .send_eoi

.ctrl_up:
    and byte [BDA_KBD_FLAGS], ~FLAG_CTRL
    jmp .send_eoi

.alt_up:
    and byte [BDA_KBD_FLAGS], ~FLAG_ALT
    ; Fall through to send_eoi

.send_eoi:
    ; Send End-Of-Interrupt to master PIC
    mov al, 0x20
    out 0x20, al

    pop ds
    pop bx
    pop ax
    iret

; ---------------------------------------------------------------------------
; .translate_and_buffer — Convert scancode in AL to ASCII, store in buffer
; ---------------------------------------------------------------------------
.translate_and_buffer:
    push cx
    push si

    mov ah, al                  ; AH = scancode for buffer storage

    ; Check scancode range (0x01-0x58)
    cmp al, 0x58
    ja .no_buffer
    cmp al, 0x01
    jb .no_buffer

    ; Determine if shift is active
    mov cl, [BDA_KBD_FLAGS]
    test cl, (FLAG_LSHIFT | FLAG_RSHIFT)
    jnz .use_shifted

    ; Check CapsLock for alpha keys
    test cl, FLAG_CAPSLOCK
    jz .use_normal
    ; CapsLock only affects alpha keys — check if this is one
    call .is_alpha_scancode
    jnc .use_normal             ; Not alpha, use normal table

    ; CapsLock active + alpha key = use shifted (uppercase)
.use_shifted:
    movzx si, ah
    mov al, [scancode_shift_table + si]
    jmp .check_ctrl

.use_normal:
    movzx si, ah
    mov al, [scancode_table + si]

.check_ctrl:
    ; If Ctrl is held and ASCII is a letter, convert to control character
    test byte [BDA_KBD_FLAGS], FLAG_CTRL
    jz .store_key
    cmp al, 'a'
    jb .check_ctrl_upper
    cmp al, 'z'
    ja .store_key
    sub al, 0x60                ; 'a'=0x61 -> Ctrl-A=0x01
    jmp .store_key

.check_ctrl_upper:
    cmp al, 'A'
    jb .store_key
    cmp al, 'Z'
    ja .store_key
    sub al, 0x40                ; 'A'=0x41 -> Ctrl-A=0x01

.store_key:
    ; AL=ASCII, AH=scancode — store word in circular buffer
    ; If ASCII is 0 and scancode is 0, skip
    or al, al
    jnz .do_store
    or ah, ah
    jz .no_buffer

.do_store:
    ; Check if buffer is full
    mov bx, [BDA_KBD_BUF_TAIL]
    mov si, bx
    add si, 2
    cmp si, BDA_KBD_BUF_END
    jb .no_wrap_tail
    mov si, BDA_KBD_BUF_START
.no_wrap_tail:
    cmp si, [BDA_KBD_BUF_HEAD]
    je .no_buffer               ; Buffer full — drop keystroke

    ; Store scancode:ASCII word at tail (AH=scancode in high byte, AL=ASCII in low)
    mov [bx], ax
    mov [BDA_KBD_BUF_TAIL], si

.no_buffer:
    pop si
    pop cx
    ret

; ---------------------------------------------------------------------------
; .is_alpha_scancode — Check if scancode in AH is an alpha key
;   Returns: CF set if alpha, CF clear if not
; ---------------------------------------------------------------------------
.is_alpha_scancode:
    ; Alpha scancodes: 0x10-0x19 (QWERTYUIOP), 0x1E-0x26 (ASDFGHJKL),
    ;                  0x2C-0x32 (ZXCVBNM)
    cmp ah, 0x10
    jb .not_alpha
    cmp ah, 0x19
    jbe .is_alpha
    cmp ah, 0x1E
    jb .not_alpha
    cmp ah, 0x26
    jbe .is_alpha
    cmp ah, 0x2C
    jb .not_alpha
    cmp ah, 0x32
    jbe .is_alpha
.not_alpha:
    clc
    ret
.is_alpha:
    stc
    ret

; ---------------------------------------------------------------------------
; INT 0x16 — Keyboard BIOS Services
; ---------------------------------------------------------------------------
int16_handler:
    cmp ah, 0x00
    je .int16_read
    cmp ah, 0x01
    je .int16_check
    cmp ah, 0x02
    je .int16_flags
    iret                        ; Unknown function — return

; ---------------------------------------------------------------------------
; AH=0x00 — Read Character (blocking wait)
;   Returns: AH=scancode, AL=ASCII
; ---------------------------------------------------------------------------
.int16_read:
    push ds
    push bx

    mov bx, BDA_SEG
    mov ds, bx

.read_wait:
    ; Enable interrupts so IRQ 1 can fire
    sti
    nop

    ; Check if buffer has data
    mov bx, [BDA_KBD_BUF_HEAD]
    cmp bx, [BDA_KBD_BUF_TAIL]
    je .read_wait               ; Buffer empty — keep waiting

    ; Read word from buffer at head
    mov ax, [bx]

    ; Advance head pointer
    add bx, 2
    cmp bx, BDA_KBD_BUF_END
    jb .read_no_wrap
    mov bx, BDA_KBD_BUF_START
.read_no_wrap:
    mov [BDA_KBD_BUF_HEAD], bx

    pop bx
    pop ds
    iret

; ---------------------------------------------------------------------------
; AH=0x01 — Check for Keystroke (non-blocking)
;   Returns: ZF set if no key, ZF clear if key available
;            AH=scancode, AL=ASCII (if key available, not removed)
; ---------------------------------------------------------------------------
.int16_check:
    push ds
    push bx

    mov bx, BDA_SEG
    mov ds, bx

    cli                         ; Prevent IRQ while checking
    mov bx, [BDA_KBD_BUF_HEAD]
    cmp bx, [BDA_KBD_BUF_TAIL]
    je .check_empty

    ; Peek at key without removing
    mov ax, [bx]
    pop bx
    pop ds

    sti
    ; Clear ZF to indicate key available (test with OR that won't be zero)
    push bp
    mov bp, sp
    and word [bp + 6], ~0x0040  ; Clear ZF in saved FLAGS on stack
    pop bp
    iret

.check_empty:
    pop bx
    pop ds
    sti
    ; Set ZF to indicate no key
    push bp
    mov bp, sp
    or word [bp + 6], 0x0040    ; Set ZF in saved FLAGS on stack
    pop bp
    iret

; ---------------------------------------------------------------------------
; AH=0x02 — Get Shift Flags
;   Returns: AL = shift flags byte from BDA 0x0417
; ---------------------------------------------------------------------------
.int16_flags:
    push ds
    push bx

    mov bx, BDA_SEG
    mov ds, bx
    mov al, [BDA_KBD_FLAGS]

    pop bx
    pop ds
    iret

; ===========================================================================
; Scancode-to-ASCII Lookup Tables
; Index = scancode (0x00-0x58)
; ===========================================================================

; Normal (unshifted) scancode table
scancode_table:
    ;       0x00  0x01  0x02  0x03  0x04  0x05  0x06  0x07
    db      0x00, 0x1B, '1',  '2',  '3',  '4',  '5',  '6'    ; 0x00-0x07
    ;       0x08  0x09  0x0A  0x0B  0x0C  0x0D  0x0E  0x0F
    db      '7',  '8',  '9',  '0',  '-',  '=',  0x08, 0x09    ; 0x08-0x0F
    ;       0x10  0x11  0x12  0x13  0x14  0x15  0x16  0x17
    db      'q',  'w',  'e',  'r',  't',  'y',  'u',  'i'     ; 0x10-0x17
    ;       0x18  0x19  0x1A  0x1B  0x1C  0x1D  0x1E  0x1F
    db      'o',  'p',  '[',  ']',  0x0D, 0x00, 'a',  's'     ; 0x18-0x1F
    ;       0x20  0x21  0x22  0x23  0x24  0x25  0x26  0x27
    db      'd',  'f',  'g',  'h',  'j',  'k',  'l',  ';'     ; 0x20-0x27
    ;       0x28  0x29  0x2A  0x2B  0x2C  0x2D  0x2E  0x2F
    db      "'",  '`',  0x00, '\',  'z',  'x',  'c',  'v'     ; 0x28-0x2F
    ;       0x30  0x31  0x32  0x33  0x34  0x35  0x36  0x37
    db      'b',  'n',  'm',  ',',  '.',  '/',  0x00, '*'     ; 0x30-0x37
    ;       0x38  0x39  0x3A  0x3B  0x3C  0x3D  0x3E  0x3F
    db      0x00, ' ',  0x00, 0x00, 0x00, 0x00, 0x00, 0x00    ; 0x38-0x3F (F1-F5)
    ;       0x40  0x41  0x42  0x43  0x44  0x45  0x46  0x47
    db      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00    ; 0x40-0x47 (F6-F10,Num,Scroll,Home)
    ;       0x48  0x49  0x4A  0x4B  0x4C  0x4D  0x4E  0x4F
    db      0x00, 0x00, '-',  0x00, 0x00, 0x00, '+',  0x00    ; 0x48-0x4F (Up,PgUp,-,Left,5,Right,+,End)
    ;       0x50  0x51  0x52  0x53  0x54  0x55  0x56  0x57
    db      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00    ; 0x50-0x57 (Down,PgDn,Ins,Del)
    ;       0x58
    db      0x00                                                ; 0x58

; Shifted scancode table
scancode_shift_table:
    ;       0x00  0x01  0x02  0x03  0x04  0x05  0x06  0x07
    db      0x00, 0x1B, '!',  '@',  '#',  '$',  '%',  '^'     ; 0x00-0x07
    ;       0x08  0x09  0x0A  0x0B  0x0C  0x0D  0x0E  0x0F
    db      '&',  '*',  '(',  ')',  '_',  '+',  0x08, 0x09    ; 0x08-0x0F
    ;       0x10  0x11  0x12  0x13  0x14  0x15  0x16  0x17
    db      'Q',  'W',  'E',  'R',  'T',  'Y',  'U',  'I'     ; 0x10-0x17
    ;       0x18  0x19  0x1A  0x1B  0x1C  0x1D  0x1E  0x1F
    db      'O',  'P',  '{',  '}',  0x0D, 0x00, 'A',  'S'     ; 0x18-0x1F
    ;       0x20  0x21  0x22  0x23  0x24  0x25  0x26  0x27
    db      'D',  'F',  'G',  'H',  'J',  'K',  'L',  ':'     ; 0x20-0x27
    ;       0x28  0x29  0x2A  0x2B  0x2C  0x2D  0x2E  0x2F
    db      '"',  '~',  0x00, '|',  'Z',  'X',  'C',  'V'     ; 0x28-0x2F
    ;       0x30  0x31  0x32  0x33  0x34  0x35  0x36  0x37
    db      'B',  'N',  'M',  '<',  '>',  '?',  0x00, '*'     ; 0x30-0x37
    ;       0x38  0x39  0x3A  0x3B  0x3C  0x3D  0x3E  0x3F
    db      0x00, ' ',  0x00, 0x00, 0x00, 0x00, 0x00, 0x00    ; 0x38-0x3F
    ;       0x40  0x41  0x42  0x43  0x44  0x45  0x46  0x47
    db      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, '7'     ; 0x40-0x47
    ;       0x48  0x49  0x4A  0x4B  0x4C  0x4D  0x4E  0x4F
    db      '8',  '9',  '-',  '4',  '5',  '6',  '+',  '1'     ; 0x48-0x4F
    ;       0x50  0x51  0x52  0x53  0x54  0x55  0x56  0x57
    db      '2',  '3',  '0',  '.',  0x00, 0x00, 0x00, 0x00    ; 0x50-0x57
    ;       0x58
    db      0x00                                                ; 0x58

; Scancode table for F-keys (AH values returned for F1-F10)
; F1=0x3B, F2=0x3C, ..., F10=0x44 — scancode is returned in AH, AL=0
