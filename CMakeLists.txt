cmake_minimum_required(VERSION 3.20)
project(QuantaVirt VERSION 1.4.0 LANGUAGES C)

# ASM is only needed for the bootable kernel build
if(BUILD_KERNEL)
    enable_language(ASM)
endif()

# Build options
option(ENABLE_TESTS "Build test suite" ON)
option(ENABLE_DOCS "Build documentation" ON)
option(ENABLE_DEBUG "Enable debug build" OFF)
option(ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(WITH_QUAC100 "Enable QUAC100 support" ON)
option(WITH_GUI "Build GUI tools (Tauri)" ON)
option(BUILD_KERNEL "Build bootable kernel ELF (quantavirt-mb.elf)" OFF)

# Compiler settings
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(BUILD_KERNEL)
    # Freestanding kernel build - no libc, no stack protector
    add_compile_options(
        -Wall
        -Wextra
        -fno-strict-aliasing
        -fno-common
        -ffreestanding
        -fno-builtin
        -mno-red-zone
        -fno-pic
        -fno-pie
        -fno-stack-protector
        -Wno-builtin-declaration-mismatch
        -Wno-unused-function
        -Wno-unused-variable
        -Wno-unused-parameter
    )
    add_compile_definitions(QUANTAVIRT_KERNEL)
else()
    # Hosted build (tests, tools)
    add_compile_options(
        -Wall
        -Wextra
        -fno-strict-aliasing
        -fno-common
        -fstack-protector-strong
        -Wno-builtin-declaration-mismatch
        -Wno-unused-function
        -Wno-unused-variable
        -Wno-unused-parameter
    )
endif()

# Architecture detection
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    set(ARCH "x86_64")
    add_compile_definitions(__X86_64__)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|ARM64")
    set(ARCH "aarch64")
    add_compile_definitions(__AARCH64__)
else()
    message(FATAL_ERROR "Unsupported architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

# Subdirectories
add_subdirectory(boot)
add_subdirectory(hypervisor)
add_subdirectory(pqc)
add_subdirectory(devices)
add_subdirectory(security)
add_subdirectory(migration)
add_subdirectory(management)

# Bootable kernel ELF (x86_64 only)
if(BUILD_KERNEL AND ARCH STREQUAL "x86_64")
    add_subdirectory(kernel)
endif()

if(ENABLE_TESTS AND NOT BUILD_KERNEL)
    enable_testing()
    add_subdirectory(tests)
endif()

# CPack configuration for Debian package generation
set(CPACK_PACKAGE_NAME "quantavirt")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "QuantaVirt Post-Quantum Cryptographic Hypervisor")
set(CPACK_PACKAGE_VENDOR "Dyber, Inc.")
set(CPACK_PACKAGE_CONTACT "dev@dyber.org")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Dyber, Inc. <dev@dyber.org>")
set(CPACK_DEBIAN_PACKAGE_SECTION "admin")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libc6 (>= 2.17)")
include(CPack)
