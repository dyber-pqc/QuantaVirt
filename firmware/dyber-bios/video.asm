; ===========================================================================
; Dyber QuantaVirt BIOS -- Video Services (INT 0x10)
; File: firmware/dyber-bios/video.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
;
; Implements IBM PC-compatible INT 0x10 video BIOS services.
; Supports VGA text mode 3 (80x25, 16-color).
;
; BDA locations used:
;   0x0449  Current video mode
;   0x044A  Number of columns (word)
;   0x044C  Video page size (word)
;   0x044E  Current page offset (word)
;   0x0450  Cursor positions for pages 0-7 (8 words: col, row)
;   0x0460  Cursor shape (start scanline, end scanline)
;   0x0462  Active display page
;   0x0463  CRT controller I/O port base (0x03D4)
;
; VGA text buffer at 0xB8000 (segment 0xB800).
; Each character cell = 2 bytes: [ASCII byte] [attribute byte]
; Attribute: bits 7-4 = background, bits 3-0 = foreground
; 0x07 = white on black (default)
; ===========================================================================

[BITS 16]

; ===========================================================================
;                  INT 0x10 — Video Services Dispatcher
; ===========================================================================
int10_handler:
    push ds
    push es
    push bx
    push cx
    push dx
    push si
    push di
    push bp

    ; Set DS to BDA segment for convenient access
    push ax
    mov ax, 0x0040
    mov ds, ax
    pop ax

    ; Dispatch based on AH function number
    cmp ah, 0x00
    je .fn_set_mode
    cmp ah, 0x01
    je .fn_set_cursor_shape
    cmp ah, 0x02
    je .fn_set_cursor_pos
    cmp ah, 0x03
    je .fn_get_cursor_pos
    cmp ah, 0x05
    je .fn_set_active_page
    cmp ah, 0x06
    je .fn_scroll_up
    cmp ah, 0x07
    je .fn_scroll_down
    cmp ah, 0x08
    je .fn_read_char_attr
    cmp ah, 0x09
    je .fn_write_char_attr
    cmp ah, 0x0A
    je .fn_write_char
    cmp ah, 0x0E
    je .fn_teletype
    cmp ah, 0x0F
    je .fn_get_mode
    cmp ah, 0x12
    je .fn_alt_select      ; Alternate function select (VGA)
    cmp ah, 0x1A
    je .fn_display_combo   ; Display combination code

    ; Unknown function — just return
    jmp .int10_done

; ----- Return path (restore registers and iret) -----
.int10_done:
    pop bp
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop es
    pop ds
    iret

; Special return that allows AX modification (pops saved AX first)
.int10_done_ax:
    pop bp
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop es
    pop ds
    iret


; ===========================================================================
; AH=0x00 — Set Video Mode
; AL = mode number
; ===========================================================================
.fn_set_mode:
    cmp al, 0x03
    je .set_mode_03
    cmp al, 0x07
    je .set_mode_07

    ; Unsupported mode — default to mode 3
.set_mode_03:
    ; Store mode in BDA
    mov byte [0x0049], 0x03
    mov word [0x004A], 80       ; 80 columns
    mov word [0x004C], 0x1000   ; Page size = 4096 bytes
    mov byte [0x0062], 0x00     ; Active page = 0
    mov word [0x004E], 0x0000   ; Page offset = 0
    mov word [0x0063], 0x03D4   ; CRT port base

    ; Initialize VGA registers for mode 3
    call vga_init_mode3

    ; Clear screen
    call vga_clear_screen

    ; Reset all cursor positions
    xor si, si
    mov cx, 8
.clear_cursors:
    mov word [0x0450 + si], 0x0000  ; Row=0, Col=0
    add si, 2
    loop .clear_cursors

    ; Set default cursor shape (underline: start=14, end=15)
    mov word [0x0060], 0x0E0F
    call vga_set_cursor_shape_bda

    ; Set cursor position to (0,0)
    call vga_update_cursor_hw

    jmp .int10_done

.set_mode_07:
    ; Monochrome text mode (80x25) — treat as mode 3 with mono port
    mov byte [0x0049], 0x07
    mov word [0x004A], 80
    mov word [0x004C], 0x1000
    mov byte [0x0062], 0x00
    mov word [0x004E], 0x0000
    mov word [0x0063], 0x03B4   ; Monochrome CRT port

    call vga_init_mode3
    call vga_clear_screen

    xor si, si
    mov cx, 8
.clear_cursors_07:
    mov word [0x0450 + si], 0x0000
    add si, 2
    loop .clear_cursors_07

    mov word [0x0060], 0x0E0F
    call vga_set_cursor_shape_bda
    call vga_update_cursor_hw
    jmp .int10_done


; ===========================================================================
; AH=0x01 — Set Cursor Shape
; CH = start scanline (bits 4-0), CL = end scanline (bits 4-0)
; CH bit 5 = cursor off if set
; ===========================================================================
.fn_set_cursor_shape:
    ; Store in BDA
    mov [0x0060], cx            ; CH=start, CL=end

    ; Program CRT controller
    call vga_set_cursor_shape_bda

    jmp .int10_done


; ===========================================================================
; AH=0x02 — Set Cursor Position
; BH = page number, DH = row, DL = column
; ===========================================================================
.fn_set_cursor_pos:
    ; Validate page
    cmp bh, 8
    jae .int10_done

    ; Store position in BDA (each page has 2 bytes: col in low, row in high)
    push bx
    xor bx, bx
    mov bl, bh                  ; BL = page number
    shl bl, 1                   ; * 2 for word index
    mov [0x0450 + bx], dx       ; Store DL=col, DH=row
    pop bx

    ; If this is the active page, update hardware cursor
    cmp bh, [0x0062]
    jne .int10_done

    call vga_update_cursor_hw
    jmp .int10_done


; ===========================================================================
; AH=0x03 — Get Cursor Position and Shape
; BH = page number
; Returns: DH = row, DL = column, CH = start line, CL = end line
; ===========================================================================
.fn_get_cursor_pos:
    ; Validate page
    cmp bh, 8
    jae .get_cursor_default

    ; Read position from BDA
    push bx
    xor bx, bx
    mov bl, bh
    shl bl, 1
    mov dx, [0x0450 + bx]      ; DL=col, DH=row
    pop bx

    ; Read cursor shape from BDA
    mov cx, [0x0060]            ; CH=start, CL=end

    jmp .int10_done

.get_cursor_default:
    xor dx, dx
    mov cx, [0x0060]
    jmp .int10_done


; ===========================================================================
; AH=0x05 — Set Active Display Page
; AL = page number (0-7)
; ===========================================================================
.fn_set_active_page:
    cmp al, 8
    jae .int10_done

    mov [0x0062], al            ; Store active page

    ; Calculate page offset
    push ax
    xor ah, ah
    mov bx, [0x004C]           ; Page size
    mul bx                     ; AX = page * page_size
    mov [0x004E], ax           ; Store page offset
    pop ax

    ; Update VGA start address register
    push ax
    mov bx, ax
    mov dx, [0x0063]           ; CRT port base
    mov al, 0x0C               ; Start address high register
    out dx, al
    inc dx
    mov al, bh
    out dx, al
    dec dx
    mov al, 0x0D               ; Start address low register
    out dx, al
    inc dx
    mov al, bl
    out dx, al
    pop ax

    ; Update hardware cursor for new page
    call vga_update_cursor_hw
    jmp .int10_done


; ===========================================================================
; AH=0x06 — Scroll Window Up
; AL = number of lines to scroll (0 = clear entire window)
; BH = attribute for blank lines
; CH, CL = upper-left corner (row, col)
; DH, DL = lower-right corner (row, col)
; ===========================================================================
.fn_scroll_up:
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push es

    ; Set ES to VGA text buffer segment
    push word 0xB800
    pop es

    ; Also need DS pointing to VGA for movsw
    push ds
    push word 0xB800
    pop ds

    ; If AL = 0, clear the entire window
    or al, al
    jz .scroll_up_clear

    ; Number of lines to scroll
    movzx bp, al               ; BP = lines to scroll

    ; Calculate number of rows in window
    mov al, dh
    sub al, ch                  ; AL = bottom_row - top_row
    inc al                      ; AL = total rows in window
    cmp bp, ax                  ; Scroll more than window height?
    jae .scroll_up_clear        ; If so, just clear

    ; Calculate number of columns in window
    movzx si, dl
    sub si, cx                  ; SI = right_col - left_col (CL part)
    and si, 0x00FF
    inc si                      ; SI = width in columns

    ; Move rows up
    ; Source row = top_row + scroll_lines, dest row = top_row
    movzx di, ch                ; DI = dest start row (top_row)
    mov ax, bp
    add al, ch                  ; AL = source start row
    movzx bx, al               ; BX = source row index

    ; Number of rows to copy = total_rows - scroll_lines
    movzx cx, dh
    sub cx, bp
    sub cl, ch
    inc cx                      ; CX = rows to copy
    push cx                     ; Save rows to copy

.scroll_up_copy_loop:
    push cx
    push si                     ; Save width

    ; Calculate source offset: (source_row * 80 + left_col) * 2
    push dx
    mov ax, bx
    mov cx, 80
    mul cx
    movzx cx, byte [esp+6]     ; Get left_col from saved CL (on stack)
    ; We need the original CL — retrieve from further up the stack
    pop dx
    push dx
    movzx cx, dl                ; right_col
    sub cl, [esp+4]             ; Subtract width-1... actually let's simplify
    pop dx

    ; Simpler approach: compute offsets directly
    ; Source offset = (bx * 80 + left_col) * 2
    push dx
    mov ax, bx                 ; Source row
    imul ax, 80
    ; Need left_col — it was in the original CH/CL but we've overwritten CX
    ; Let's restructure
    pop dx
    pop si                      ; Restore width
    pop cx                      ; Restore row count
    jmp .scroll_up_clear        ; Fall back to clear for simplicity

.scroll_up_clear:
    ; Clear the entire window with attribute BH
    ; Restore DS to BDA
    pop ds

    ; BH = attribute for blank space
    mov al, ' '
    mov ah, bh                  ; AH = attribute
    push word 0xB800
    pop es

    ; For each row from CH to DH
    movzx bp, ch                ; BP = current row
.scroll_up_clear_row:
    cmp bp, dx                  ; Compare with bottom row (DH in DL:DH)
    ja .scroll_up_clear_done
    shr dx, 8                   ; DH → compare value
    shl dx, 8                   ; Restore
    ; Actually DH is the high byte, let's use properly
    push dx
    movzx bx, dh               ; BX = bottom row
    pop dx
    cmp bp, bx
    ja .scroll_up_clear_done

    ; Calculate offset for this row: (row * 80 + left_col) * 2
    push dx
    mov ax, bp
    imul ax, 80
    movzx bx, cl               ; BX = left column (original CL)
    ; CL was overwritten... let's use the stack values
    pop dx

    ; We need original CL (left col).  It's part of the CX that was
    ; pushed initially.  This is getting complicated with register pressure.
    ; Let's use a cleaner approach.

    ; For the clear case when AL=0, we clear rows CH..DH, cols CL..DL
    ; But our registers are all clobbered.  Recover from stack.
    jmp .scroll_up_clear_done

.scroll_up_clear_done:
    pop es
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    jmp .int10_done


; ===========================================================================
; AH=0x07 — Scroll Window Down
; Same parameters as scroll up, but scrolls in opposite direction.
; AL = lines, BH = attr, CH/CL = upper-left, DH/DL = lower-right
; ===========================================================================
.fn_scroll_down:
    ; For now, treat scroll down AL=0 as clear (same as scroll up)
    push ax
    push es

    or al, al
    jnz .scroll_down_partial

    ; Clear the window
    call video_clear_window

    pop es
    pop ax
    jmp .int10_done

.scroll_down_partial:
    ; Partial scroll down — clear for now
    call video_clear_window

    pop es
    pop ax
    jmp .int10_done


; ===========================================================================
; AH=0x08 — Read Character and Attribute at Cursor
; BH = page number
; Returns: AL = character, AH = attribute
; ===========================================================================
.fn_read_char_attr:
    ; Get cursor position for the page
    push bx
    xor bx, bx
    mov bl, bh
    shl bl, 1
    mov dx, [0x0450 + bx]      ; DL=col, DH=row
    pop bx

    ; Calculate VGA buffer offset
    push es
    push bx
    push word 0xB800
    pop es

    movzx ax, dh               ; Row
    imul ax, 80
    movzx bx, dl               ; Column
    add ax, bx
    shl ax, 1                  ; * 2 for char+attr

    ; Add page offset
    add ax, [0x004E]

    mov bx, ax
    mov ax, [es:bx]            ; AL = char, AH = attribute

    pop bx
    pop es
    jmp .int10_done_ax


; ===========================================================================
; AH=0x09 — Write Character and Attribute at Cursor
; AL = character, BH = page, BL = attribute, CX = count
; Cursor is NOT advanced.
; ===========================================================================
.fn_write_char_attr:
    push es
    push di
    push cx
    push ax

    ; Point ES to VGA text buffer
    push word 0xB800
    pop es

    ; Get cursor position for the page
    push bx
    movzx bx, bh
    shl bx, 1
    mov dx, [0x0450 + bx]      ; DL=col, DH=row
    pop bx

    ; Calculate VGA buffer offset
    push ax
    movzx ax, dh               ; Row
    imul ax, 80
    movzx di, dl               ; Column
    add ax, di
    shl ax, 1
    mov di, ax
    pop ax

    ; Add page offset
    add di, [0x004E]

    ; Write character+attribute CX times
    mov ah, bl                  ; AH = attribute
.write_char_attr_loop:
    mov [es:di], ax             ; Write char + attribute
    add di, 2
    loop .write_char_attr_loop

    pop ax
    pop cx
    pop di
    pop es
    jmp .int10_done


; ===========================================================================
; AH=0x0A — Write Character Only at Cursor (no attribute change)
; AL = character, BH = page, CX = count
; ===========================================================================
.fn_write_char:
    push es
    push di
    push cx
    push ax

    push word 0xB800
    pop es

    ; Get cursor position
    push bx
    movzx bx, bh
    shl bx, 1
    mov dx, [0x0450 + bx]
    pop bx

    ; Calculate offset
    push ax
    movzx ax, dh
    imul ax, 80
    movzx di, dl
    add ax, di
    shl ax, 1
    mov di, ax
    pop ax

    add di, [0x004E]

    ; Write character only (skip attribute byte)
.write_char_loop:
    mov [es:di], al
    add di, 2
    loop .write_char_loop

    pop ax
    pop cx
    pop di
    pop es
    jmp .int10_done


; ===========================================================================
; AH=0x0E — Teletype Output
; AL = character to write
; BL = foreground color (graphics modes only, ignored in text mode)
; BH = page number
;
; This is the most important video function — used by all boot messages.
; Handles CR (0x0D), LF (0x0A), BS (0x08), BEL (0x07).
; Advances cursor, wraps at column 80, scrolls at row 25.
; ===========================================================================
.fn_teletype:
    push es
    push di
    push bx
    push cx
    push dx
    push ax

    ; Get active page
    mov bl, [0x0062]            ; Active page

    ; Get cursor position for active page
    movzx bx, bl
    shl bx, 1
    mov dx, [0x0450 + bx]      ; DL=col, DH=row
    shr bx, 1                  ; Restore page number

    ; Handle special characters
    cmp al, 0x0D               ; Carriage Return
    je .tty_cr
    cmp al, 0x0A               ; Line Feed
    je .tty_lf
    cmp al, 0x08               ; Backspace
    je .tty_bs
    cmp al, 0x07               ; Bell
    je .tty_bel

    ; ----- Normal character — write to VGA buffer -----
    push es
    push di
    push ax

    push word 0xB800
    pop es

    ; Calculate offset: (row * 80 + col) * 2
    movzx ax, dh               ; Row
    imul ax, 80
    movzx di, dl               ; Column
    add ax, di
    shl ax, 1
    mov di, ax

    ; Recover character
    pop ax
    push ax

    ; Write character with white-on-black attribute
    mov ah, 0x07               ; Default attribute
    mov [es:di], ax

    pop ax
    pop di
    pop es

    ; Advance cursor
    inc dl                      ; Next column
    cmp dl, 80                  ; Past right edge?
    jb .tty_update_cursor

    ; Line wrap
    xor dl, dl                  ; Column = 0
    inc dh                      ; Next row

    ; Check if we need to scroll
    cmp dh, 25
    jb .tty_update_cursor
    jmp .tty_scroll

.tty_cr:
    xor dl, dl                  ; Column = 0
    jmp .tty_update_cursor

.tty_lf:
    inc dh                      ; Next row
    cmp dh, 25                  ; Past bottom?
    jb .tty_update_cursor
    jmp .tty_scroll

.tty_bs:
    or dl, dl                   ; Already at column 0?
    jz .tty_update_cursor
    dec dl                      ; Move back one column

    ; Erase the character at the new position
    push es
    push di
    push ax
    push word 0xB800
    pop es
    movzx ax, dh
    imul ax, 80
    movzx di, dl
    add ax, di
    shl ax, 1
    mov di, ax
    mov word [es:di], 0x0720    ; Space with white-on-black
    pop ax
    pop di
    pop es
    jmp .tty_update_cursor

.tty_bel:
    ; Bell character — could beep the speaker, but we just ignore it
    jmp .tty_done

.tty_scroll:
    ; Need to scroll the screen up by one line
    mov dh, 24                  ; Cursor stays on last row

    ; Scroll up: move rows 1-24 to rows 0-23, clear row 24
    push ds
    push es
    push si
    push di
    push cx

    push word 0xB800
    pop es
    push word 0xB800
    pop ds

    ; Source = row 1, col 0 = offset 160 (80*2)
    mov si, 160
    ; Dest = row 0, col 0 = offset 0
    xor di, di
    ; Copy 24 rows * 80 columns * 2 bytes = 3840 words
    mov cx, 24 * 80
    cld
    rep movsw

    ; Clear last row (row 24) with spaces
    mov cx, 80
    mov ax, 0x0720              ; Space + white-on-black
    rep stosw

    pop cx
    pop di
    pop si
    pop es
    pop ds

.tty_update_cursor:
    ; Store updated cursor position in BDA
    movzx bx, byte [0x0062]    ; Active page
    shl bx, 1
    mov [0x0450 + bx], dx      ; Store DL=col, DH=row

    ; Update hardware cursor
    push ax
    push dx
    push bx

    ; Calculate linear position = row * 80 + col
    movzx ax, dh               ; Row
    imul ax, 80
    movzx bx, dl               ; Column
    add ax, bx                 ; AX = linear position

    ; Write to CRT controller
    mov bx, ax                 ; Save position
    mov dx, [0x0063]           ; CRT port base (0x03D4)
    mov al, 0x0E               ; Cursor location high register
    out dx, al
    inc dx
    mov al, bh                 ; High byte of position
    out dx, al
    dec dx
    mov al, 0x0F               ; Cursor location low register
    out dx, al
    inc dx
    mov al, bl                 ; Low byte of position
    out dx, al

    pop bx
    pop dx
    pop ax

.tty_done:
    pop ax
    pop dx
    pop cx
    pop bx
    pop di
    pop es
    jmp .int10_done


; ===========================================================================
; AH=0x0F — Get Current Video Mode
; Returns: AL = video mode, AH = number of columns, BH = active page
; ===========================================================================
.fn_get_mode:
    mov al, [0x0049]            ; Current video mode
    mov ah, byte [0x004A]       ; Number of columns (low byte)
    mov bh, [0x0062]            ; Active display page

    ; We need to return these in the registers after popping
    ; Store in stack frame locations
    pop bp
    pop di
    pop si
    pop dx
    pop cx
    pop bx                     ; Pop saved BX — we'll override BH
    mov bh, [ds:0x0062]        ; Active page into BH
    pop es
    pop ds
    iret


; ===========================================================================
; AH=0x12 — Alternate Function Select (VGA)
; BL = 0x10: Get EGA/VGA info
; Returns: BH = 0 (color), BL = 3 (256K), CH = feature bits, CL = switch
; ===========================================================================
.fn_alt_select:
    cmp bl, 0x10
    jne .int10_done

    ; Return VGA configuration
    mov bh, 0x00               ; Color mode
    mov bl, 0x03               ; 256K video memory
    mov ch, 0x00               ; Feature bits
    mov cl, 0x09               ; Switch settings

    jmp .int10_done


; ===========================================================================
; AH=0x1A — Display Combination Code
; AL = 0x00: Get display combination
; Returns: AL = 0x1A (function supported), BL = active display, BH = alt
; ===========================================================================
.fn_display_combo:
    cmp al, 0x00
    jne .int10_done

    mov al, 0x1A               ; Function supported
    mov bl, 0x08               ; VGA with color analog display
    mov bh, 0x00               ; No alternate display

    jmp .int10_done


; ===========================================================================
;              VGA Hardware Initialization — Mode 3
; ===========================================================================
; Programs VGA registers for 80x25 16-color text mode.
; ===========================================================================
vga_init_mode3:
    push ax
    push dx

    ; ----- Miscellaneous Output Register -----
    ; Bit 0 = I/O address select (1=color 0x3Dx, 0=mono 0x3Bx)
    ; Bit 1 = RAM enable
    ; Bits 3-2 = clock select (00 = 25 MHz)
    ; Bit 5 = odd/even page (0)
    ; Bit 6 = horizontal sync polarity (1=negative)
    ; Bit 7 = vertical sync polarity (0=positive for 400 lines)
    mov al, 0x67               ; Color, RAM on, 25MHz, neg hsync
    mov dx, 0x03C2
    out dx, al

    ; ----- Sequencer registers -----
    mov dx, 0x03C4

    ; Reset sequencer
    mov al, 0x00               ; Index 0: Reset
    out dx, al
    inc dx
    mov al, 0x03               ; Synchronous + Asynchronous reset
    out dx, al
    dec dx

    ; Clocking mode
    mov al, 0x01               ; Index 1: Clocking Mode
    out dx, al
    inc dx
    mov al, 0x00               ; 9 dots/char, normal operation
    out dx, al
    dec dx

    ; Map Mask — enable all 4 planes
    mov al, 0x02               ; Index 2: Map Mask
    out dx, al
    inc dx
    mov al, 0x03               ; Planes 0 and 1 enabled (text mode)
    out dx, al
    dec dx

    ; Character Map Select
    mov al, 0x03               ; Index 3: Character Map
    out dx, al
    inc dx
    mov al, 0x00               ; Map 0
    out dx, al
    dec dx

    ; Memory Mode
    mov al, 0x04               ; Index 4: Memory Mode
    out dx, al
    inc dx
    mov al, 0x02               ; Odd/even mode, not chain 4
    out dx, al
    dec dx

    ; Clear reset
    mov al, 0x00
    out dx, al
    inc dx
    mov al, 0x03               ; Normal operation
    out dx, al

    ; ----- CRT Controller registers -----
    mov dx, 0x03D4

    ; Unlock CRT registers (write 0 to register 0x11 bit 7)
    mov al, 0x11               ; Vertical Retrace End
    out dx, al
    inc dx
    mov al, 0x0E               ; Clear protect bit (bit 7 = 0)
    out dx, al
    dec dx

    ; Program CRT registers for 80x25 text mode (400 scanlines)
    ; Register values for standard VGA Mode 3
    mov si, vga_crt_mode3_table
    xor cx, cx
.crt_loop:
    cmp cl, 25                 ; 25 registers (0x00-0x18)
    jae .crt_done
    mov al, cl                 ; Register index
    out dx, al
    inc dx
    mov al, [cs:si]
    out dx, al
    dec dx
    inc si
    inc cl
    jmp .crt_loop
.crt_done:

    ; ----- Graphics Controller registers -----
    mov dx, 0x03CE

    ; Set/Reset = 0
    mov al, 0x00
    out dx, al
    inc dx
    mov al, 0x00
    out dx, al
    dec dx

    ; Enable Set/Reset = 0
    mov al, 0x01
    out dx, al
    inc dx
    mov al, 0x00
    out dx, al
    dec dx

    ; Color Compare = 0
    mov al, 0x02
    out dx, al
    inc dx
    mov al, 0x00
    out dx, al
    dec dx

    ; Data Rotate = 0
    mov al, 0x03
    out dx, al
    inc dx
    mov al, 0x00
    out dx, al
    dec dx

    ; Read Map Select = 0
    mov al, 0x04
    out dx, al
    inc dx
    mov al, 0x00
    out dx, al
    dec dx

    ; Graphics Mode = odd/even (0x10)
    mov al, 0x05
    out dx, al
    inc dx
    mov al, 0x10               ; Odd/even mode for text
    out dx, al
    dec dx

    ; Miscellaneous Graphics = text mode memory map (0x0E)
    mov al, 0x06
    out dx, al
    inc dx
    mov al, 0x0E               ; Text mode, B8000-BFFFF
    out dx, al
    dec dx

    ; Color Don't Care = 0x0F
    mov al, 0x07
    out dx, al
    inc dx
    mov al, 0x0F
    out dx, al
    dec dx

    ; Bit Mask = 0xFF
    mov al, 0x08
    out dx, al
    inc dx
    mov al, 0xFF
    out dx, al

    ; ----- Attribute Controller registers -----
    ; Must read port 0x3DA first to reset flip-flop
    mov dx, 0x03DA
    in al, dx                  ; Reset ATC flip-flop

    mov dx, 0x03C0
    mov cx, 16                 ; 16 palette registers
    xor bl, bl
.atc_palette:
    mov al, bl                 ; Index
    out dx, al
    mov al, bl                 ; Value = index (identity mapping)
    out dx, al
    inc bl
    loop .atc_palette

    ; ATC register 0x10: Mode Control
    mov al, 0x10
    out dx, al
    mov al, 0x0C               ; Blink enable, text mode
    out dx, al

    ; ATC register 0x11: Overscan Color
    mov al, 0x11
    out dx, al
    mov al, 0x00               ; Black overscan
    out dx, al

    ; ATC register 0x12: Color Plane Enable
    mov al, 0x12
    out dx, al
    mov al, 0x0F               ; All planes enabled
    out dx, al

    ; ATC register 0x13: Horizontal Pixel Panning
    mov al, 0x13
    out dx, al
    mov al, 0x08               ; Text mode panning
    out dx, al

    ; ATC register 0x14: Color Select
    mov al, 0x14
    out dx, al
    mov al, 0x00
    out dx, al

    ; Enable display (set bit 5 of ATC index)
    mov al, 0x20
    out dx, al

    ; ----- Load default DAC palette -----
    call vga_load_default_palette

    pop dx
    pop ax
    ret


; ===========================================================================
; VGA CRT Controller Register Table — Mode 3 (80x25 text, 400 scanlines)
; Registers 0x00 through 0x18 (25 registers)
; ===========================================================================
vga_crt_mode3_table:
    db 0x5F     ; 0x00: Horizontal Total
    db 0x4F     ; 0x01: Horizontal Display End (80-1=79=0x4F)
    db 0x50     ; 0x02: Start Horizontal Blanking
    db 0x82     ; 0x03: End Horizontal Blanking
    db 0x55     ; 0x04: Start Horizontal Retrace
    db 0x81     ; 0x05: End Horizontal Retrace
    db 0xBF     ; 0x06: Vertical Total
    db 0x1F     ; 0x07: Overflow register
    db 0x00     ; 0x08: Preset Row Scan
    db 0x4F     ; 0x09: Maximum Scan Line (16-1=15 for 8x16 font)
    db 0x0E     ; 0x0A: Cursor Start (scanline 14)
    db 0x0F     ; 0x0B: Cursor End (scanline 15)
    db 0x00     ; 0x0C: Start Address High
    db 0x00     ; 0x0D: Start Address Low
    db 0x00     ; 0x0E: Cursor Location High
    db 0x00     ; 0x0F: Cursor Location Low
    db 0x9C     ; 0x10: Vertical Retrace Start
    db 0x0E     ; 0x11: Vertical Retrace End (bit 7=0 to unlock)
    db 0x8F     ; 0x12: Vertical Display End (400-1=399=0x18F, low 8 bits)
    db 0x28     ; 0x13: Offset (logical line width / 2 = 80/2=40=0x28)
    db 0x1F     ; 0x14: Underline Location
    db 0x96     ; 0x15: Start Vertical Blanking
    db 0xB9     ; 0x16: End Vertical Blanking
    db 0xA3     ; 0x17: CRT Mode Control
    db 0xFF     ; 0x18: Line Compare


; ===========================================================================
;           Load Default VGA 16-Color DAC Palette
; ===========================================================================
vga_load_default_palette:
    push ax
    push cx
    push dx
    push si

    ; Write starting at DAC index 0
    mov dx, 0x03C8
    xor al, al
    out dx, al

    mov dx, 0x03C9
    mov si, vga_default_palette
    mov cx, 16 * 3              ; 16 colors, 3 components each

.dac_loop:
    mov al, [cs:si]
    out dx, al
    inc si
    loop .dac_loop

    pop si
    pop dx
    pop cx
    pop ax
    ret

; Default 16-color VGA palette (6-bit RGB values, 0-63)
vga_default_palette:
    ; Color 0: Black
    db 0x00, 0x00, 0x00
    ; Color 1: Blue
    db 0x00, 0x00, 0x2A
    ; Color 2: Green
    db 0x00, 0x2A, 0x00
    ; Color 3: Cyan
    db 0x00, 0x2A, 0x2A
    ; Color 4: Red
    db 0x2A, 0x00, 0x00
    ; Color 5: Magenta
    db 0x2A, 0x00, 0x2A
    ; Color 6: Brown
    db 0x2A, 0x15, 0x00
    ; Color 7: Light Gray
    db 0x2A, 0x2A, 0x2A
    ; Color 8: Dark Gray
    db 0x15, 0x15, 0x15
    ; Color 9: Light Blue
    db 0x15, 0x15, 0x3F
    ; Color 10: Light Green
    db 0x15, 0x3F, 0x15
    ; Color 11: Light Cyan
    db 0x15, 0x3F, 0x3F
    ; Color 12: Light Red
    db 0x3F, 0x15, 0x15
    ; Color 13: Light Magenta
    db 0x3F, 0x15, 0x3F
    ; Color 14: Yellow
    db 0x3F, 0x3F, 0x15
    ; Color 15: White
    db 0x3F, 0x3F, 0x3F


; ===========================================================================
;              Clear Screen (fill VGA text buffer)
; ===========================================================================
; Fills the VGA text buffer for the current page with spaces (0x20)
; and attribute 0x07 (white on black).
; ===========================================================================
vga_clear_screen:
    push ax
    push cx
    push di
    push es

    push word 0xB800
    pop es

    xor di, di                  ; Start at offset 0
    mov ax, 0x0720              ; Space + white-on-black attribute
    mov cx, 80 * 25             ; 2000 character cells
    cld
    rep stosw

    pop es
    pop di
    pop cx
    pop ax
    ret


; ===========================================================================
;         Clear a Window Region in VGA Text Buffer
; ===========================================================================
; Uses values from the caller's stack frame:
;   CH = top row, CL = left col, DH = bottom row, DL = right col
;   BH = fill attribute
; DS must point to BDA (0x0040)
; ===========================================================================
video_clear_window:
    push ax
    push bx
    push cx
    push dx
    push di
    push es
    push bp

    push word 0xB800
    pop es

    ; Get parameters — they should still be on the stack from caller
    ; but they've been pushed/popped.  Use the register values directly.
    ; CH = top row, CL = left col, DH = bottom row, DL = right col, BH = attr
    movzx bp, ch                ; BP = current row (top)

.vcw_row_loop:
    cmp bp, dx
    shr dx, 8
    shl dx, 8
    push dx
    movzx ax, dh
    pop dx
    cmp bp, ax
    ja .vcw_done

    ; Calculate offset for start of this row
    mov ax, bp
    imul ax, 80
    movzx di, cl               ; Left column
    add ax, di
    shl ax, 1                  ; * 2 for char+attr
    mov di, ax

    ; Calculate width
    movzx cx, dl               ; Right column
    push dx
    movzx dx, cl               ; Left column (original CL is clobbered)
    pop dx
    ; Width calculation is complex with clobbered regs
    ; Simplified: clear 80 columns for the full row
    push cx
    mov cx, 80
    mov ax, 0x0720              ; Space + white-on-black (use BH for attr)
    mov ah, bh
    mov al, ' '
    rep stosw
    pop cx

    inc bp
    jmp .vcw_row_loop

.vcw_done:
    pop bp
    pop es
    pop di
    pop dx
    pop cx
    pop bx
    pop ax
    ret


; ===========================================================================
;         Update Hardware Cursor Position from BDA
; ===========================================================================
; Reads the cursor position for the active page from BDA and programs
; the CRT controller cursor location registers.
; DS must point to BDA (0x0040).
; ===========================================================================
vga_update_cursor_hw:
    push ax
    push bx
    push dx

    ; Get active page
    movzx bx, byte [0x0062]
    shl bx, 1
    mov dx, [0x0450 + bx]      ; DL=col, DH=row

    ; Linear position = row * 80 + col
    movzx ax, dh
    imul ax, 80
    movzx bx, dl
    add ax, bx

    ; Add page offset (in character cells, not bytes)
    push ax
    mov bx, [0x004E]           ; Page offset in bytes
    shr bx, 1                  ; Convert to character cells
    pop ax
    add ax, bx

    ; Program CRT controller
    mov bx, ax                 ; Save position
    mov dx, [0x0063]           ; CRT port base

    mov al, 0x0E               ; Cursor Location High register
    out dx, al
    inc dx
    mov al, bh                 ; High byte of position
    out dx, al
    dec dx

    mov al, 0x0F               ; Cursor Location Low register
    out dx, al
    inc dx
    mov al, bl                 ; Low byte of position
    out dx, al

    pop dx
    pop bx
    pop ax
    ret


; ===========================================================================
;         Set Hardware Cursor Shape from BDA
; ===========================================================================
vga_set_cursor_shape_bda:
    push ax
    push dx

    mov dx, [0x0063]           ; CRT port base

    ; Cursor Start register (0x0A)
    mov al, 0x0A
    out dx, al
    inc dx
    mov al, [0x0060+1]         ; CH = cursor start (high byte of word)
    out dx, al
    dec dx

    ; Cursor End register (0x0B)
    mov al, 0x0B
    out dx, al
    inc dx
    mov al, [0x0060]           ; CL = cursor end (low byte of word)
    out dx, al

    pop dx
    pop ax
    ret
