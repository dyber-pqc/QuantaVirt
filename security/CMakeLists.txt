# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Security Module

file(GLOB_RECURSE SECURITY_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/**/*.c
)

add_library(quantavirt_security STATIC ${SECURITY_SOURCES})

target_include_directories(quantavirt_security PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_include_directories(quantavirt_security PRIVATE
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/boot/include
    ${CMAKE_SOURCE_DIR}/pqc/include
)
