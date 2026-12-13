/* QuantaVirt AArch64 Linux guest runner. QEMU virt with -m 1G: RAM from
 * 0x40000000; this image below 0x48000000, the guest's RAM above it. */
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
    . = ALIGN(4096);
    __bss_start = .;
    .bss : { *(.bss*) *(COMMON) }
    . = ALIGN(8);
    __bss_end = .;
    . = ALIGN(4096);
    __image_end = .;
    ASSERT(__image_end <= 0x48000000, "runner overlaps the guest's RAM")

    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
