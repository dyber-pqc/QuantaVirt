# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Post-Quantum Cryptography

file(GLOB_RECURSE PQC_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/algorithms/**/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/crypto/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/keystore/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/quac100/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/rng/*.c
)

add_library(quantavirt_pqc STATIC ${PQC_SOURCES})

target_include_directories(quantavirt_pqc PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_include_directories(quantavirt_pqc PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/boot/include
)
