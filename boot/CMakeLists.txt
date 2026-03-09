# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Boot Module

file(GLOB_RECURSE BOOT_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/common/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/bios/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/multiboot/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/uefi/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/firmware/*.c
)

add_library(quantavirt_boot STATIC ${BOOT_SOURCES})

target_include_directories(quantavirt_boot PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_include_directories(quantavirt_boot PRIVATE
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/pqc/include
    ${CMAKE_SOURCE_DIR}/migration
)

target_compile_options(quantavirt_boot PRIVATE
    -Wno-error  # Boot code may use non-standard patterns
)
