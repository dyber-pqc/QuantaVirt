# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Device Emulation

file(GLOB_RECURSE DEVICE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/**/*.c
)

# Overlay networking (VXLAN/Geneve tunnel encapsulation)
# Sources auto-discovered via GLOB_RECURSE:
#   network/overlay/vxlan.c
#   network/overlay/geneve.c
#   network/overlay/tunnel_mgr.c

add_library(quantavirt_devices STATIC ${DEVICE_SOURCES})

target_include_directories(quantavirt_devices PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/network/overlay
)

target_include_directories(quantavirt_devices PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/boot/include
    ${CMAKE_SOURCE_DIR}/pqc/include
)
