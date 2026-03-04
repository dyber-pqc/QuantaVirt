# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Live Migration

file(GLOB_RECURSE MIGRATION_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/transport/*.c
)

add_library(quantavirt_migration STATIC ${MIGRATION_SOURCES})

target_include_directories(quantavirt_migration PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_include_directories(quantavirt_migration PRIVATE
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/boot/include
    ${CMAKE_SOURCE_DIR}/pqc/include
)
