; ===========================================================================
; Dyber QuantaVirt BIOS -- Disk Services (INT 0x13)
; File: firmware/dyber-bios/disk.asm
; Copyright (c) 2024 Dyber, Inc.
; SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
; ===========================================================================
;
; INT 0x13 handler for disk I/O. Supports:
;   AH=0x00  Reset disk system
;   AH=0x02  Read sectors (CHS)
;   AH=0x08  Get drive parameters
;   AH=0x15  Get disk type
;   AH=0x41  Check INT 13h extensions
;   AH=0x42  Extended read sectors (LBA)
;   AH=0x48  Get extended drive parameters
;
; Also provides:
;   - IDE PIO read driver (primary/secondary, master/slave)
;   - ATAPI PACKET command for CD-ROM (READ_10)
;   - El Torito CD-ROM boot support
;
; All code is 16-bit real mode.
; ===========================================================================

[BITS 16]

; ---------------------------------------------------------------------------
; IDE controller port definitions
; ---------------------------------------------------------------------------
%define IDE_PRI_DATA        0x1F0
%define IDE_PRI_ERROR       0x1F1
%define IDE_PRI_SECCOUNT    0x1F2
%define IDE_PRI_LBA_LO      0x1F3
%define IDE_PRI_LBA_MID     0x1F4
%define IDE_PRI_LBA_HI      0x1F5
%define IDE_PRI_DRIVE        0x1F6
%define IDE_PRI_STATUS       0x1F7
%define IDE_PRI_COMMAND      0x1F7
%define IDE_PRI_CONTROL      0x3F6

%define IDE_SEC_DATA        0x170
%define IDE_SEC_ERROR       0x171
%define IDE_SEC_SECCOUNT    0x172
%define IDE_SEC_LBA_LO      0x173
%define IDE_SEC_LBA_MID     0x174
%define IDE_SEC_LBA_HI      0x175
%define IDE_SEC_DRIVE        0x176
%define IDE_SEC_STATUS       0x177
%define IDE_SEC_COMMAND      0x177
%define IDE_SEC_CONTROL      0x376

; IDE status register bits
%define IDE_SR_BSY          0x80
%define IDE_SR_DRDY         0x40
%define IDE_SR_DRQ          0x08
%define IDE_SR_ERR          0x01

; IDE commands
%define IDE_CMD_READ_PIO     0x20
%define IDE_CMD_IDENTIFY     0xEC
%define IDE_CMD_ATAPI_IDENT  0xA1
%define IDE_CMD_PACKET       0xA0

; SCSI opcodes for ATAPI
%define SCSI_READ_10         0x28

; Drive geometry defaults (standard CHS for HDD)
%define DEFAULT_CYLINDERS    1024
%define DEFAULT_HEADS        16
%define DEFAULT_SECTORS      63

; CD-ROM sector size
%define CDROM_SECTOR_SIZE    2048

; El Torito constants
%define ISO_BOOT_RECORD_SECTOR  17
%define EL_TORITO_MAGIC     0x01    ; Validation entry platform ID (x86)

; BIOS data area locations for disk
%define BDA_DISK_STATUS      0x0474  ; Last disk operation status
%define BDA_NUM_HDD          0x0475  ; Number of hard drives

; ---------------------------------------------------------------------------
; BIOS variable area for disk subsystem (in segment 0x0040 or fixed address)
; We reserve space at 0x7E00 (above the boot sector at 0x7C00)
; ---------------------------------------------------------------------------
%define DISK_VAR_BASE        0x7E00
%define DISK_NUM_HDD         DISK_VAR_BASE + 0
%define DISK_IS_ATAPI        DISK_VAR_BASE + 1   ; nonzero if drive is ATAPI

; ===================================================================
;  INT 0x13 — Main Disk Services Dispatcher
; ===================================================================
int13_handler:
    sti
    push bp
    mov bp, sp
    push ds
    push si
    push di

    ; Set DS to zero for flat addressing of BIOS data area
    xor si, si
    mov ds, si

    cmp ah, 0x00
    je .fn_reset
    cmp ah, 0x02
    je .fn_read_chs
    cmp ah, 0x08
    je .fn_get_params
    cmp ah, 0x15
    je .fn_get_disk_type
    cmp ah, 0x41
    je .fn_check_ext
    cmp ah, 0x42
    je .fn_ext_read
    cmp ah, 0x48
    je .fn_ext_params

    ; Unsupported function — return AH=0x01 (invalid command), CF set
    mov ah, 0x01
    jmp .return_error

; -------------------------------------------------------------------
; AH=0x00: Reset disk system
; -------------------------------------------------------------------
.fn_reset:
    call ide_reset
    xor ah, ah                  ; AH = 0 success
    jmp .return_ok

; -------------------------------------------------------------------
; AH=0x02: Read sectors (CHS addressing)
;   AL = sector count
;   CH = cylinder low 8 bits
;   CL = sector number (bits 0-5) | cylinder high 2 bits (bits 6-7)
;   DH = head number
;   DL = drive number
;   ES:BX = buffer address
; -------------------------------------------------------------------
.fn_read_chs:
    push eax
    push ebx
    push ecx
    push edx

    ; Save sector count
    movzx edi, al               ; sector count in EDI

    ; Extract CHS components
    movzx eax, ch               ; cylinder low 8 bits
    mov si, cx
    shr si, 6
    and si, 0x03                ; cylinder high 2 bits
    shl si, 8
    or ax, si                   ; EAX = full cylinder number

    movzx esi, cl
    and si, 0x3F                ; SI = sector number (1-based)

    movzx ebp, dh               ; EBP = head number (reuse bp temporarily)

    ; Convert CHS to LBA:
    ;   LBA = (C * heads_per_cyl + H) * sectors_per_track + S - 1
    imul eax, DEFAULT_HEADS     ; C * heads_per_cyl
    add eax, ebp                ; + H
    imul eax, DEFAULT_SECTORS   ; * sectors_per_track
    add eax, esi                ; + S
    dec eax                     ; - 1 (sectors are 1-based)

    ; Set up for ide_read_sectors
    ; EAX = LBA (already set)
    mov cl, al                  ; CL = sector count (saved earlier)

    ; DL is already the drive number from caller
    ; ES:BX is already set by caller

    call ide_read_sectors
    jc .fn_read_chs_error

    pop edx
    pop ecx
    pop ebx
    pop eax
    mov al, cl                  ; AL = sectors actually read (CL was count)
    xor ah, ah                  ; AH = 0 success
    jmp .return_ok

.fn_read_chs_error:
    pop edx
    pop ecx
    pop ebx
    pop eax
    ; AH is set by ide_read_sectors
    jmp .return_error

; -------------------------------------------------------------------
; AH=0x08: Get drive parameters
; -------------------------------------------------------------------
.fn_get_params:
    cmp dl, 0xE0
    jae .fn_get_params_cdrom

    ; Hard disk parameters
    ; CH = max cylinder low 8 bits
    ; CL bits 0-5 = max sector, bits 6-7 = max cylinder high 2
    ; DH = max head
    ; DL = number of hard drives
    mov ch, ((DEFAULT_CYLINDERS - 1) & 0xFF)
    mov cl, (DEFAULT_SECTORS & 0x3F)
    mov al, ((DEFAULT_CYLINDERS - 1) >> 8) & 0x03
    shl al, 6
    or cl, al
    mov dh, (DEFAULT_HEADS - 1)
    mov dl, 1                   ; one hard drive
    xor ah, ah
    mov bl, 0                   ; drive type (not used for HDD)
    jmp .return_ok

.fn_get_params_cdrom:
    ; CHS not applicable for CD-ROM
    mov ah, 0x07                ; drive type unknown / not available
    jmp .return_error

; -------------------------------------------------------------------
; AH=0x15: Get disk type
; -------------------------------------------------------------------
.fn_get_disk_type:
    cmp dl, 0x80
    jb .fn_disk_type_floppy

    ; Hard disk or CD-ROM: return AH=3 (hard disk with valid geometry)
    mov ah, 0x03
    ; CX:DX = total sectors (for HDD)
    cmp dl, 0xE0
    jae .fn_disk_type_cdrom

    ; HDD: approximate sector count
    mov cx, (DEFAULT_CYLINDERS * DEFAULT_HEADS * DEFAULT_SECTORS) >> 16
    mov dx, (DEFAULT_CYLINDERS * DEFAULT_HEADS * DEFAULT_SECTORS) & 0xFFFF
    jmp .return_ok

.fn_disk_type_cdrom:
    mov cx, 0
    mov dx, 0
    jmp .return_ok

.fn_disk_type_floppy:
    ; No floppy support
    mov ah, 0x00                ; no such drive
    jmp .return_error

; -------------------------------------------------------------------
; AH=0x41: Check INT 13h extensions present
;   Input: BX=0x55AA, DL=drive
;   Output: BX=0xAA55, AH=major version, CX=support bitmap
; -------------------------------------------------------------------
.fn_check_ext:
    cmp bx, 0x55AA
    jne .fn_check_ext_fail

    cmp dl, 0x80
    jb .fn_check_ext_fail       ; no extensions for floppy

    mov bx, 0xAA55              ; signature
    mov ah, 0x30                ; version 3.0 (EDD)
    mov cx, 0x0005              ; bit 0 = LBA access, bit 2 = EDD supported
    mov al, 0
    jmp .return_ok

.fn_check_ext_fail:
    mov ah, 0x01                ; invalid command
    jmp .return_error

; -------------------------------------------------------------------
; AH=0x42: Extended read sectors (LBA via DAP)
;   Input: DL=drive, DS:SI=Disk Address Packet
;   DAP: [0] size(1), [1] reserved(1), [2] count(2),
;        [4] buffer_offset(2), [6] buffer_segment(2), [8] LBA(8)
; -------------------------------------------------------------------
.fn_ext_read:
    push eax
    push ebx
    push ecx
    push edx
    push es

    ; Retrieve the caller's DS:SI — the caller pushed DS on our stack.
    ; We need the caller's DS which is on the stack. bp+offset.
    ; Stack layout (from push bp; push ds; push si; push di):
    ;   [bp-2] = old DS (caller's DS)
    ;   [bp-4] = old SI (caller's SI)
    ; But we also did push eax..es on top. Let's re-read from caller.
    ; Actually, SI was saved but we overwrote it. Recover from stack.
    mov si, [bp - 4]            ; caller's SI
    mov ax, [bp - 2]            ; caller's DS
    mov ds, ax                  ; now DS:SI = DAP

    ; Parse DAP
    movzx ecx, word [ds:si + 2] ; sector count
    mov bx, [ds:si + 4]         ; buffer offset
    mov ax, [ds:si + 6]         ; buffer segment
    mov es, ax                   ; ES:BX = target buffer
    mov eax, [ds:si + 8]        ; LBA low 32 bits (high 32 ignored)

    ; Restore DS to zero
    push word 0
    pop ds

    mov cl, cl                  ; sector count in CL (already low byte of ECX)
    ; DL still has drive number

    call ide_read_sectors
    jc .fn_ext_read_error

    pop es
    pop edx
    pop ecx
    pop ebx
    pop eax
    xor ah, ah
    jmp .return_ok

.fn_ext_read_error:
    pop es
    pop edx
    pop ecx
    pop ebx
    pop eax
    ; AH set by ide_read_sectors
    jmp .return_error

; -------------------------------------------------------------------
; AH=0x48: Get extended drive parameters
;   Input: DL=drive, DS:SI=result buffer
;   Fills: size(2), info_flags(2), cylinders(4), heads(4),
;          sectors_per_track(4), total_sectors(8), bytes_per_sector(2)
; -------------------------------------------------------------------
.fn_ext_params:
    push es
    push di
    push eax

    ; Get caller's DS:SI
    mov di, [bp - 4]            ; caller's SI
    mov ax, [bp - 2]            ; caller's DS
    mov es, ax                  ; ES:DI = result buffer

    ; Buffer size
    mov word [es:di + 0], 26     ; minimum result buffer size

    ; Info flags: bit 1 = CHS info valid, bit 2 = removable
    cmp dl, 0xE0
    jae .fn_ext_params_cdrom

    ; HDD parameters
    mov word [es:di + 2], 0x0002  ; CHS valid
    mov dword [es:di + 4], DEFAULT_CYLINDERS
    mov dword [es:di + 8], DEFAULT_HEADS
    mov dword [es:di + 12], DEFAULT_SECTORS
    ; total sectors (64-bit)
    mov dword [es:di + 16], DEFAULT_CYLINDERS * DEFAULT_HEADS * DEFAULT_SECTORS
    mov dword [es:di + 20], 0     ; high dword = 0
    mov word [es:di + 24], 512    ; bytes per sector
    jmp .fn_ext_params_done

.fn_ext_params_cdrom:
    mov word [es:di + 2], 0x0006  ; removable, CHS invalid
    mov dword [es:di + 4], 0      ; cylinders N/A
    mov dword [es:di + 8], 0      ; heads N/A
    mov dword [es:di + 12], 0     ; spt N/A
    ; total sectors: report a large number (700MB / 2048)
    mov dword [es:di + 16], 358400  ; ~700MB in 2048-byte sectors
    mov dword [es:di + 20], 0
    mov word [es:di + 24], CDROM_SECTOR_SIZE

.fn_ext_params_done:
    pop eax
    pop di
    pop es
    xor ah, ah
    jmp .return_ok

; -------------------------------------------------------------------
; Common return paths
; -------------------------------------------------------------------
.return_ok:
    ; Clear carry flag in the caller's FLAGS on the stack
    ; The FLAGS word pushed by the INT instruction is at [bp+6] (after
    ; the pushes of bp we did: INT pushes FLAGS, CS, IP; then we push bp)
    ; Stack from INT: [bp+6]=FLAGS, [bp+4]=CS, [bp+2]=IP, [bp]=old bp
    and word [bp + 6], 0xFFFE   ; clear CF in saved FLAGS
    pop di
    pop si
    pop ds
    pop bp
    iret

.return_error:
    ; Set carry flag in caller's FLAGS
    or word [bp + 6], 0x0001    ; set CF in saved FLAGS
    pop di
    pop si
    pop ds
    pop bp
    iret


; ===================================================================
;  IDE PIO — Low-level Routines
; ===================================================================

; -------------------------------------------------------------------
; ide_reset:
;   Soft-reset the IDE controller on the primary channel.
;   Clobbers: AX, DX
; -------------------------------------------------------------------
ide_reset:
    push ax
    push dx

    ; Assert SRST (bit 2) via control register
    mov dx, IDE_PRI_CONTROL
    mov al, 0x04                ; SRST = 1
    out dx, al

    ; Small delay (~5 us) — 4 I/O port reads
    in al, 0x80
    in al, 0x80
    in al, 0x80
    in al, 0x80

    ; De-assert SRST
    mov al, 0x00
    out dx, al

    ; Wait for BSY to clear
    call ide_wait_ready

    pop dx
    pop ax
    ret

; -------------------------------------------------------------------
; ide_wait_ready:
;   Polls the primary IDE status port until BSY clears and DRDY sets.
;   Timeout after ~65536 iterations.
;   Input: none (uses primary channel)
;   Output: AL = last status, CF set on timeout
;   Clobbers: AX, CX, DX
; -------------------------------------------------------------------
ide_wait_ready:
    mov dx, IDE_PRI_STATUS
    xor cx, cx                  ; 65536 iterations

.poll:
    in al, dx
    test al, IDE_SR_BSY
    jz .not_busy
    loop .poll
    stc                         ; timeout
    ret

.not_busy:
    test al, IDE_SR_DRDY
    jnz .ready
    loop .poll
    stc
    ret

.ready:
    clc
    ret

; -------------------------------------------------------------------
; ide_wait_drq:
;   Wait for DRQ bit to become set (data ready).
;   Input: DX = status port
;   Output: AL = status, CF set on error/timeout
;   Clobbers: AX, CX
; -------------------------------------------------------------------
ide_wait_drq:
    xor cx, cx                  ; 65536 iterations

.poll:
    in al, dx
    test al, IDE_SR_BSY
    jnz .continue
    test al, IDE_SR_ERR
    jnz .error
    test al, IDE_SR_DRQ
    jnz .done
.continue:
    loop .poll
    stc                         ; timeout
    ret

.error:
    stc
    ret

.done:
    clc
    ret

; -------------------------------------------------------------------
; ide_select_drive:
;   Select master or slave on primary channel.
;   Input: DL = drive number (0x80=master, 0x81=slave,
;                             0xE0=ATAPI master)
;   Output: CF set on timeout
;   Clobbers: AX, DX (port DX)
; -------------------------------------------------------------------
ide_select_drive:
    push dx

    mov al, 0xA0                ; master
    cmp dl, 0x81
    jne .not_slave
    mov al, 0xB0                ; slave
.not_slave:

    mov dx, IDE_PRI_DRIVE
    out dx, al

    ; Small delay for drive select to take effect
    mov dx, IDE_PRI_STATUS
    in al, dx
    in al, dx
    in al, dx
    in al, dx

    call ide_wait_ready

    pop dx
    ret

; -------------------------------------------------------------------
; ide_detect_atapi:
;   Check if the currently selected drive is ATAPI.
;   Sends ATAPI IDENTIFY command and checks signature.
;   Input: DL = drive number
;   Output: CF clear = ATAPI, CF set = not ATAPI (regular ATA)
;   Clobbers: AX, CX, DX
; -------------------------------------------------------------------
ide_detect_atapi:
    push dx

    ; Select the drive first
    call ide_select_drive
    jc .not_atapi

    ; Check ATAPI signature in LBA_MID and LBA_HI
    ; After reset, ATAPI devices set LBA_MID=0x14, LBA_HI=0xEB
    mov dx, IDE_PRI_LBA_MID
    in al, dx
    cmp al, 0x14
    jne .try_identify

    mov dx, IDE_PRI_LBA_HI
    in al, dx
    cmp al, 0xEB
    jne .try_identify

    ; Signature matches ATAPI
    pop dx
    clc
    ret

.try_identify:
    ; Send ATAPI IDENTIFY command (0xA1) and check if it succeeds
    mov dx, IDE_PRI_SECCOUNT
    xor al, al
    out dx, al                  ; sector count = 0
    mov dx, IDE_PRI_LBA_LO
    out dx, al
    mov dx, IDE_PRI_LBA_MID
    out dx, al
    mov dx, IDE_PRI_LBA_HI
    out dx, al

    mov dx, IDE_PRI_COMMAND
    mov al, IDE_CMD_ATAPI_IDENT
    out dx, al

    ; Wait for DRQ or error
    mov dx, IDE_PRI_STATUS
    call ide_wait_drq
    jc .not_atapi

    ; Drain 256 words of IDENTIFY data (we discard it)
    mov dx, IDE_PRI_DATA
    mov cx, 256
.drain_ident:
    in ax, dx
    loop .drain_ident

    pop dx
    clc
    ret

.not_atapi:
    pop dx
    stc
    ret

; -------------------------------------------------------------------
; ide_read_sectors:
;   Read sectors from ATA or ATAPI drive via PIO.
;
;   Input:
;     EAX = LBA (28-bit for ATA, 32-bit for ATAPI)
;     CL  = sector count (1-255)
;     DL  = drive (0x80 = HDD master, 0x81 = HDD slave,
;                  0xE0 = CD-ROM)
;     ES:BX = destination buffer
;
;   Output:
;     CF set on error, AH = error status
;     CF clear on success, AH = 0
;
;   Clobbers: EAX, ECX, EDX, ESI, EDI
; -------------------------------------------------------------------
ide_read_sectors:
    push ebx
    push es

    ; Check if this is a CD-ROM drive
    cmp dl, 0xE0
    jae .atapi_path

    ; Also check ATAPI signature for drives >= 0x80
    push eax
    push ecx
    call ide_detect_atapi
    pop ecx
    pop eax
    jnc .atapi_path

    ; ---------------------------------------------------------------
    ; ATA PIO read path (512-byte sectors)
    ; ---------------------------------------------------------------
.ata_read:
    ; Select drive and set up LBA
    push eax
    push ecx

    ; Select drive with LBA mode
    ; Drive/head register: bits 7-5 = 111 (LBA mode), bit 4 = drive,
    ;                      bits 3-0 = LBA bits 24-27
    mov ah, al                  ; save LBA low byte
    mov al, dl
    sub al, 0x80                ; 0 = master, 1 = slave
    shl al, 4                   ; shift to bit 4
    or al, 0xE0                 ; LBA mode + bits 7-5
    push eax
    mov eax, [esp + 4]          ; recover original EAX (LBA)
    shr eax, 24
    and al, 0x0F                ; LBA bits 24-27
    mov ah, al
    pop eax
    and al, 0xF0                ; keep drive select bits
    or al, ah                   ; merge LBA high nibble (wrong: ah was clobbered)

    ; Let's redo this more carefully
    pop ecx
    pop eax

    push eax
    push ecx

    ; Drive select with LBA bits 24-27
    push eax
    shr eax, 24
    and al, 0x0F                ; LBA[27:24]
    mov ah, dl
    sub ah, 0x80                ; drive index (0 or 1)
    shl ah, 4                   ; bit 4
    or al, ah
    or al, 0xE0                 ; LBA mode
    mov dx, IDE_PRI_DRIVE
    out dx, al
    pop eax

    ; Small delay for drive select
    mov dx, IDE_PRI_STATUS
    in al, dx
    in al, dx
    in al, dx
    in al, dx

    pop ecx
    pop eax

    push eax
    push ecx

    ; Sector count
    mov dx, IDE_PRI_SECCOUNT
    mov al, cl
    out dx, al

    ; LBA low byte
    pop ecx
    pop eax
    push eax
    push ecx

    mov dx, IDE_PRI_LBA_LO
    out dx, al                  ; LBA[7:0]

    mov dx, IDE_PRI_LBA_MID
    push eax
    shr eax, 8
    out dx, al                  ; LBA[15:8]
    pop eax

    mov dx, IDE_PRI_LBA_HI
    push eax
    shr eax, 16
    out dx, al                  ; LBA[23:16]
    pop eax

    ; Issue READ SECTORS command
    mov dx, IDE_PRI_COMMAND
    mov al, IDE_CMD_READ_PIO
    out dx, al

    ; Read CL sectors, each 512 bytes = 256 words
    pop ecx
    pop eax

    movzx ecx, cl               ; sector count

.ata_sector_loop:
    push ecx

    ; Wait for DRQ
    mov dx, IDE_PRI_STATUS
    call ide_wait_drq
    jc .ata_read_error

    ; Read 256 words (512 bytes) into ES:BX
    mov dx, IDE_PRI_DATA
    mov cx, 256
    mov di, bx
.ata_word_loop:
    in ax, dx
    mov [es:di], ax
    add di, 2
    loop .ata_word_loop

    ; Advance buffer pointer
    add bx, 512

    ; Check for buffer overflow (segment crossing)
    jnc .ata_no_seg_advance
    ; Advance segment by 0x1000 (64KB)
    mov ax, es
    add ax, 0x1000
    mov es, ax
.ata_no_seg_advance:

    pop ecx
    loop .ata_sector_loop

    ; Success
    pop es
    pop ebx
    xor ah, ah
    clc
    ret

.ata_read_error:
    pop ecx                     ; balance stack from sector loop push
    pop es
    pop ebx
    mov ah, 0x04                ; sector not found / read error
    stc
    ret

    ; ---------------------------------------------------------------
    ; ATAPI PACKET read path (2048-byte sectors)
    ; For CD-ROM, the caller's LBA refers to 512-byte logical sectors.
    ; We must convert: ATAPI_LBA = LBA / 4, read 2048-byte sectors.
    ; ---------------------------------------------------------------
.atapi_path:
    push eax
    push ecx

    ; Select drive
    call ide_select_drive
    jc .atapi_error_pop

    pop ecx
    pop eax

    ; Convert 512-byte LBA to 2048-byte ATAPI LBA
    ; ATAPI_LBA = LBA / 4
    ; ATAPI sector count = ceil(count / 4) for 512-byte equivalents,
    ; but for simplicity we read ceil((count * 512) / 2048) ATAPI sectors
    push eax
    push ecx

    ; Calculate number of ATAPI sectors needed
    movzx eax, cl               ; 512-byte sector count
    add eax, 3
    shr eax, 2                  ; ceil(count / 4)
    mov [cs:.atapi_count], al

    pop ecx
    pop eax

    ; Convert LBA: divide by 4
    shr eax, 2

    ; Store ATAPI LBA for CDB
    mov [cs:.atapi_lba], eax

    ; Set byte count for transfer (sector_count * 2048)
    movzx ecx, byte [cs:.atapi_count]
    shl ecx, 11                 ; * 2048
    mov dx, IDE_PRI_LBA_MID
    mov al, cl                  ; byte count low
    out dx, al
    mov dx, IDE_PRI_LBA_HI
    mov al, ch                  ; byte count high
    out dx, al

    ; Feature register: PIO mode (no DMA)
    mov dx, IDE_PRI_ERROR       ; feature register (write)
    xor al, al
    out dx, al

    ; Sector count = 0 for ATAPI
    mov dx, IDE_PRI_SECCOUNT
    out dx, al

    ; Issue PACKET command
    mov dx, IDE_PRI_COMMAND
    mov al, IDE_CMD_PACKET
    out dx, al

    ; Wait for DRQ (drive ready for command packet)
    mov dx, IDE_PRI_STATUS
    call ide_wait_drq
    jc .atapi_error

    ; Send 12-byte SCSI CDB (READ_10)
    ; CDB: [0]=0x28, [1]=0, [2-5]=LBA(BE), [6]=0, [7-8]=count(BE),
    ;       [9]=0, [10]=0, [11]=0
    mov dx, IDE_PRI_DATA

    ; Word 0: opcode + flags
    mov ax, (SCSI_READ_10 & 0xFF)  ; opcode in low byte, 0 in high
    out dx, ax

    ; Word 1: LBA high 16 bits (big-endian)
    mov eax, [cs:.atapi_lba]
    bswap eax                   ; convert to big-endian
    push eax
    shr eax, 16
    out dx, ax                  ; LBA bytes [2..3]

    ; Word 2: LBA low 16 bits (big-endian)
    pop eax
    and eax, 0xFFFF
    out dx, ax                  ; LBA bytes [4..5]

    ; Word 3: reserved + transfer length high byte
    movzx ax, byte [cs:.atapi_count]
    xchg al, ah                 ; big-endian count
    ; Actually CDB bytes [6]=0, [7]=count_hi
    mov al, 0                   ; byte 6 = 0
    ; ah has count already
    ; Transfer length: bytes [7..8] = count (big-endian 16-bit)
    ; word 3 = byte[6] | (byte[7] << 8)
    mov ah, 0                   ; count high byte (usually 0 for small reads)
    out dx, ax

    ; Word 4: transfer length low byte + control
    movzx ax, byte [cs:.atapi_count]
    ; byte[8] = count_low, byte[9] = 0
    out dx, ax

    ; Word 5: pad (bytes [10..11] = 0)
    xor ax, ax
    out dx, ax

    ; Now read data: atapi_count * 2048 bytes = atapi_count * 1024 words
    movzx ecx, byte [cs:.atapi_count]

.atapi_sector_loop:
    push ecx

    ; Wait for DRQ for each sector
    mov dx, IDE_PRI_STATUS
    call ide_wait_drq
    jc .atapi_read_err_pop

    ; Read 2048 bytes = 1024 words
    mov dx, IDE_PRI_DATA
    mov cx, 1024
    mov di, bx
.atapi_word_loop:
    in ax, dx
    mov [es:di], ax
    add di, 2
    loop .atapi_word_loop

    ; Advance buffer by 2048 bytes
    add bx, 2048
    jnc .atapi_no_seg
    mov ax, es
    add ax, 0x1000
    mov es, ax
.atapi_no_seg:

    pop ecx
    loop .atapi_sector_loop

    ; Success
    pop es
    pop ebx
    xor ah, ah
    clc
    ret

.atapi_read_err_pop:
    pop ecx
.atapi_error:
    pop es
    pop ebx
    mov ah, 0x20                ; controller failure
    stc
    ret

.atapi_error_pop:
    pop ecx
    pop eax
    jmp .atapi_error

; ATAPI temporary storage (in code segment)
.atapi_lba:     dd 0
.atapi_count:   db 0


; ===================================================================
;  El Torito CD-ROM Boot
; ===================================================================
;
; el_torito_boot:
;   Reads ISO 9660 boot record, parses El Torito catalog,
;   loads boot image, and jumps to it.
;
;   Input: DL = CD-ROM drive number (0xE0)
;
;   Uses a temporary buffer at 0x8000:0x0000 for reading sectors.
; ===================================================================

%define ELTORITO_BUF_SEG     0x0800
%define ELTORITO_BUF_OFF     0x0000
%define BOOT_LOAD_SEG        0x07C0    ; 0x7C00 linear
%define BOOT_LOAD_OFF        0x0000

el_torito_boot:
    push es
    push ds
    push bp
    pusha

    mov [cs:.el_drive], dl       ; save drive number

    ; ----- Step 1: Read ISO descriptor at sector 17 (0x11) -----
    ; Sector 17 is the Boot Record Volume Descriptor.
    ; For ATAPI, we use raw ATAPI LBA (2048-byte sectors), so LBA=17.
    ; We call our own int13 AH=0x42 with a DAP.

    ; Set up DAP on the stack
    mov ax, cs
    mov ds, ax

    ; Build DAP at .el_dap
    mov byte [.el_dap + 0], 16   ; DAP size
    mov byte [.el_dap + 1], 0    ; reserved
    mov word [.el_dap + 2], 1    ; read 1 sector
    mov word [.el_dap + 4], ELTORITO_BUF_OFF
    mov word [.el_dap + 6], ELTORITO_BUF_SEG
    ; For CD-ROM, the LBA in DAP is in 512-byte units for INT 0x13
    ; Sector 17 in 2048-byte = sector 68 in 512-byte
    mov dword [.el_dap + 8], 68  ; LBA low (17 * 4)
    mov dword [.el_dap + 12], 0  ; LBA high

    ; We need to read 2048 bytes = 4 x 512-byte sectors
    mov word [.el_dap + 2], 4

    mov ah, 0x42
    mov dl, [cs:.el_drive]
    lea si, [.el_dap]
    int 0x13
    jc .el_torito_fail

    ; ----- Verify Boot Record Volume Descriptor -----
    mov ax, ELTORITO_BUF_SEG
    mov es, ax
    mov di, ELTORITO_BUF_OFF

    ; Check for "CD001" signature at offset 1
    cmp byte [es:di + 0], 0x00  ; type = 0 (boot record)
    jne .el_torito_fail
    cmp byte [es:di + 1], 'C'
    jne .el_torito_fail
    cmp byte [es:di + 2], 'D'
    jne .el_torito_fail
    cmp byte [es:di + 3], '0'
    jne .el_torito_fail
    cmp byte [es:di + 4], '0'
    jne .el_torito_fail
    cmp byte [es:di + 5], '1'
    jne .el_torito_fail

    ; Check for "EL TORITO SPECIFICATION" at offset 7
    cmp byte [es:di + 7], 'E'
    jne .el_torito_fail
    cmp byte [es:di + 8], 'L'
    jne .el_torito_fail

    ; Get boot catalog absolute sector (32-bit LE at offset 0x47)
    mov eax, [es:di + 0x47]
    mov [cs:.el_boot_cat_lba], eax

    ; ----- Step 2: Read the Boot Catalog sector -----
    ; Convert 2048-byte LBA to 512-byte LBA (* 4)
    shl eax, 2
    mov dword [cs:.el_dap + 8], eax
    mov word [cs:.el_dap + 2], 4       ; 4 sectors (2048 bytes)

    mov ah, 0x42
    mov dl, [cs:.el_drive]
    lea si, [.el_dap]
    mov ax, cs
    mov ds, ax
    mov ah, 0x42
    int 0x13
    jc .el_torito_fail

    ; ----- Step 3: Parse Validation Entry (first 0x20 bytes) -----
    mov ax, ELTORITO_BUF_SEG
    mov es, ax
    mov di, ELTORITO_BUF_OFF

    ; Validation Entry: [0]=header_id(1), [1]=platform(1), ...
    ;                   [0x1E]=key55(1), [0x1F]=keyAA(1)
    cmp byte [es:di + 0], 0x01  ; header ID must be 0x01
    jne .el_torito_fail
    cmp byte [es:di + 0x1E], 0x55
    jne .el_torito_fail
    cmp byte [es:di + 0x1F], 0xAA
    jne .el_torito_fail

    ; Checksum validation: sum of all 16-bit words in entry = 0
    xor ax, ax
    mov cx, 16                  ; 32 bytes / 2
    mov si, di
.el_checksum_loop:
    add ax, [es:si]
    add si, 2
    loop .el_checksum_loop
    test ax, ax
    jnz .el_torito_fail

    ; ----- Step 4: Parse Initial/Default Entry (next 0x20 bytes) -----
    add di, 0x20                ; offset to default entry

    ; [0] = boot indicator (0x88 = bootable, 0x00 = not bootable)
    cmp byte [es:di + 0], 0x88
    jne .el_torito_fail

    ; [1] = boot media type
    ;   0 = no emulation, 1 = 1.2M floppy, 2 = 1.44M floppy,
    ;   3 = 2.88M floppy, 4 = hard disk
    mov al, [es:di + 1]
    mov [cs:.el_media_type], al

    ; [2..3] = load segment (0 means default 0x07C0)
    mov ax, [es:di + 2]
    test ax, ax
    jnz .el_got_segment
    mov ax, BOOT_LOAD_SEG
.el_got_segment:
    mov [cs:.el_load_seg], ax

    ; [4..5] = system type (ignored)

    ; [6..7] = sector count (in 512-byte virtual sectors)
    mov ax, [es:di + 6]
    test ax, ax
    jnz .el_got_count
    mov ax, 4                   ; default: 1 CD sector = 4 * 512
.el_got_count:
    mov [cs:.el_sector_count], ax

    ; [8..11] = load LBA (absolute sector in 2048-byte CD sectors)
    mov eax, [es:di + 8]
    mov [cs:.el_load_lba], eax

    ; ----- Step 5: Load boot image -----
    ; Convert CD LBA to 512-byte LBA
    mov eax, [cs:.el_load_lba]
    shl eax, 2

    mov dword [cs:.el_dap + 8], eax
    movzx ecx, word [cs:.el_sector_count]
    mov [cs:.el_dap + 2], cx

    mov ax, [cs:.el_load_seg]
    mov word [cs:.el_dap + 6], ax
    mov word [cs:.el_dap + 4], BOOT_LOAD_OFF

    mov ax, cs
    mov ds, ax
    mov ah, 0x42
    mov dl, [cs:.el_drive]
    lea si, [.el_dap]
    int 0x13
    jc .el_torito_fail

    ; ----- Step 6: Jump to boot image -----
    popa
    pop bp                      ; discard saved bp
    pop ds
    pop es

    ; Set DL = boot drive for the loaded boot image
    mov dl, [cs:.el_drive]

    ; Jump to loaded boot code
    jmp 0x0000:0x7C00

.el_torito_fail:
    popa
    pop bp
    pop ds
    pop es
    stc
    ret

; El Torito local variables (in code segment)
.el_drive:          db 0
.el_boot_cat_lba:   dd 0
.el_media_type:     db 0
.el_load_seg:       dw 0
.el_load_lba:       dd 0
.el_sector_count:   dw 0

; DAP used by El Torito routines
.el_dap:
    db 16                       ; DAP size
    db 0                        ; reserved
    dw 0                        ; sector count
    dw 0                        ; buffer offset
    dw 0                        ; buffer segment
    dd 0                        ; LBA low
    dd 0                        ; LBA high


; ===================================================================
;  End of INT 0x13 Disk Services
; ===================================================================
