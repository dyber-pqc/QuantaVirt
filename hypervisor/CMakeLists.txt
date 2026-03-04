# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Hypervisor Core

file(GLOB_RECURSE HYPERVISOR_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/arch/${ARCH}/**/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/core/**/*.c
)

# Collect assembly files
file(GLOB_RECURSE HYPERVISOR_ASM
    ${CMAKE_CURRENT_SOURCE_DIR}/arch/${ARCH}/*.asm
)

add_library(quantavirt_hypervisor STATIC ${HYPERVISOR_SOURCES})

target_include_directories(quantavirt_hypervisor PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include/quantavirt
)

target_include_directories(quantavirt_hypervisor PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/arch/${ARCH}
    ${CMAKE_CURRENT_SOURCE_DIR}/core
    ${CMAKE_SOURCE_DIR}/pqc/include
    ${CMAKE_SOURCE_DIR}/boot/include
)

target_compile_definitions(quantavirt_hypervisor PRIVATE
    QUANTAVIRT_KERNEL
)
