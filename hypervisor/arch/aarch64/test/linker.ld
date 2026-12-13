/* QuantaVirt AArch64 boot test (QEMU virt: RAM from 0x40000000) */
OUTPUT_FORMAT("elf64-littleaarch64")
OUTPUT_ARCH(aarch64)
ENTRY(_start)

SECTIONS {
    . = 0x40080000;
    __image_start = .;
    .text : { *(.text.boot) *(.text*) }
    . = ALIGN(4096);
    .rodata : { *(.rodata*) }
    . = ALIGN(4096);
    .data : { *(.data*) }

    /* The guest: its own pages, mapped into the guest at IPA 0x40000000 */
    . = ALIGN(4096);
    .guest : {
        __guest_start = .;
        *(.guest)
        . = ALIGN(4096);
        __guest_end = .;
    }

    . = ALIGN(4096);
    __bss_start = .;
    .bss : { *(.bss*) *(COMMON) }
    . = ALIGN(8);
    __bss_end = .;

    /* 2 MiB of guest RAM mapped with one stage-2 block descriptor */
    .guest_block (NOLOAD) : ALIGN(0x200000) {
        __guest_block = .;
        . += 0x200000;
    }
    __image_end = .;

    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
