# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Kernel - Multiboot2 Bootable ELF Target

# =========================================================================
# NASM Assembly Support
# =========================================================================

find_program(NASM_EXECUTABLE nasm REQUIRED)

# nasm_assemble: compile .asm files to .o with NASM
function(nasm_assemble output_var)
    set(result)
    foreach(asm_file ${ARGN})
        get_filename_component(asm_name ${asm_file} NAME_WE)
        # Create a unique output name by hashing the source path
        string(MD5 path_hash "${asm_file}")
        string(SUBSTRING "${path_hash}" 0 8 short_hash)
        set(obj_file "${CMAKE_CURRENT_BINARY_DIR}/${asm_name}_${short_hash}.o")
        add_custom_command(
            OUTPUT ${obj_file}
            COMMAND ${NASM_EXECUTABLE} -f elf64 -g -F dwarf ${QV_NASM_DEFINES}
                    -o ${obj_file} ${asm_file}
            DEPENDS ${asm_file}
            COMMENT "NASM: ${asm_file}"
            VERBATIM
        )
        list(APPEND result ${obj_file})
    endforeach()
    set(${output_var} ${result} PARENT_SCOPE)
endfunction()

# =========================================================================
# Assembly Sources (Multiboot2 boot path)
# =========================================================================

set(KERNEL_ASM_SOURCES
    ${CMAKE_SOURCE_DIR}/boot/multiboot/header.asm
    ${CMAKE_SOURCE_DIR}/boot/multiboot/entry.asm
    ${CMAKE_SOURCE_DIR}/boot/common/handlers.asm
    ${CMAKE_SOURCE_DIR}/boot/common/svm_asm.asm
    ${CMAKE_SOURCE_DIR}/boot/common/retbleed.asm
    ${CMAKE_SOURCE_DIR}/boot/common/cpu_safe.asm
    ${CMAKE_SOURCE_DIR}/boot/common/vmx_nested_guest.asm
    ${CMAKE_SOURCE_DIR}/boot/common/svm_nested_guest.asm
    ${CMAKE_SOURCE_DIR}/hypervisor/arch/x86_64/interrupts/handlers.asm
    ${CMAKE_SOURCE_DIR}/hypervisor/arch/x86_64/trampoline.asm
)

# NOTE: hypervisor/arch/x86_64/entry.asm is intentionally excluded.
# It defines a conflicting _start for direct 64-bit boot (non-Multiboot2).
# The Multiboot2 path uses boot/multiboot/entry.asm which handles 32→64 bit.

nasm_assemble(KERNEL_ASM_OBJECTS ${KERNEL_ASM_SOURCES})

# =========================================================================
# Kernel ELF Target
# =========================================================================

add_executable(quantavirt-mb.elf
    ${CMAKE_CURRENT_SOURCE_DIR}/stubs.c
    ${KERNEL_ASM_OBJECTS}
)

# Include paths (match all module include paths)
target_include_directories(quantavirt-mb.elf PRIVATE
    ${CMAKE_SOURCE_DIR}/boot/include
    ${CMAKE_SOURCE_DIR}/boot
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/hypervisor/include/quantavirt
    ${CMAKE_SOURCE_DIR}/hypervisor/arch/${ARCH}
    ${CMAKE_SOURCE_DIR}/hypervisor/core
    ${CMAKE_SOURCE_DIR}/pqc/include
    ${CMAKE_SOURCE_DIR}/pqc
    ${CMAKE_SOURCE_DIR}/devices
    ${CMAKE_SOURCE_DIR}/security
    ${CMAKE_SOURCE_DIR}/migration
    ${CMAKE_SOURCE_DIR}/management
)

# Freestanding compile flags for stubs.c
target_compile_options(quantavirt-mb.elf PRIVATE
    -ffreestanding
    -fno-builtin
    -mno-red-zone
    -fno-pic
    -fno-pie
    -fno-stack-protector
    -Wno-builtin-declaration-mismatch
)

# Link all 7 static libraries
# Use --start-group/--end-group for circular dependency resolution.
# Use --allow-multiple-definition because boot and hypervisor intentionally
# provide separate implementations of shared interfaces (idt, heap, cpu, etc.)
target_link_libraries(quantavirt-mb.elf PRIVATE
    -Wl,--allow-multiple-definition
    -Wl,--start-group
    quantavirt_boot
    quantavirt_hypervisor
    quantavirt_pqc
    quantavirt_devices
    quantavirt_security
    quantavirt_migration
    quantavirt_management
    -Wl,--end-group
)

# Freestanding linker flags
set(KERNEL_LINKER_SCRIPT "${CMAKE_SOURCE_DIR}/boot/multiboot/linker.ld")

target_link_options(quantavirt-mb.elf PRIVATE
    -nostdlib
    -nostartfiles
    -nodefaultlibs
    -static
    -no-pie
    "LINKER:-T,${KERNEL_LINKER_SCRIPT}"
    -lgcc
    "LINKER:--build-id=none"
    "LINKER:-z,max-page-size=4096"
    "LINKER:--warn-unresolved-symbols"
    "LINKER:-Map,${CMAKE_BINARY_DIR}/quantavirt-mb.map"
)

# Rebuild when linker script changes
set_target_properties(quantavirt-mb.elf PROPERTIES
    LINK_DEPENDS "${KERNEL_LINKER_SCRIPT}"
)
