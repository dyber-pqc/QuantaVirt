.section .text.boot
.global _start

_start:
    msr     daifset, #0xf
    mrs     x1, mpidr_el1
    and     x1, x1, #0xFF
    cbnz    x1, secondary_wait
    ldr     x0, =_stack_top
    mov     sp, x0
    ldr     x0, =__bss_start
    ldr     x1, =__bss_end
1:  cmp     x0, x1
    b.ge    2f
    str     xzr, [x0], #8
    b       1b
2:  bl      test_main
halt:
    wfi
    b       halt

secondary_wait:
    wfe
    b       secondary_wait

#define UART_BASE   0x09000000
#define UART_DR     0x00
#define UART_FR     0x18

.global uart_putc
uart_putc:
    ldr     x1, =UART_BASE
1:  ldr     w2, [x1, #UART_FR]
    tst     w2, #(1 << 5)
    b.ne    1b
    str     w0, [x1, #UART_DR]
    ret

.global uart_puts
uart_puts:
    mov     x3, x30
    mov     x4, x0
1:  ldrb    w0, [x4], #1
    cbz     w0, 2f
    bl      uart_putc
    b       1b
2:  mov     x30, x3
    ret

.global uart_puthex
uart_puthex:
    mov     x3, x30
    mov     x4, x0
    mov     x5, #60
1:  lsr     x0, x4, x5
    and     x0, x0, #0xF
    cmp     x0, #10
    b.lt    2f
    add     x0, x0, #('a' - 10)
    b       3f
2:  add     x0, x0, #'0'
3:  bl      uart_putc
    subs    x5, x5, #4
    b.ge    1b
    mov     x30, x3
    ret

.section .bss
.align 16
_stack_bottom:
    .space 0x4000
.global _stack_top
_stack_top:
