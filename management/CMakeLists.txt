# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Management Plane

file(GLOB_RECURSE MANAGEMENT_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/**/*.c
)

add_library(quantavirt_management STATIC ${MANAGEMENT_SOURCES})

target_include_directories(quantavirt_management PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)

target_include_directories(quantavirt_management PRIVATE
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/boot/include
    ${CMAKE_SOURCE_DIR}/pqc/include
)

if(NOT BUILD_KERNEL)
    target_link_libraries(quantavirt_management PRIVATE
        pthread
    )
endif()
