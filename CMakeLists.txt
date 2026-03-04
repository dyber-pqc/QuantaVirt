cmake_minimum_required(VERSION 3.20)
project(QuantaVirt VERSION 0.1.0 LANGUAGES C ASM)

# Build options
option(ENABLE_TESTS "Build test suite" ON)
option(ENABLE_DOCS "Build documentation" ON)
option(ENABLE_DEBUG "Enable debug build" OFF)
option(ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(WITH_QUAC100 "Enable QUAC100 support" ON)
option(WITH_GUI "Build GUI tools (Tauri)" ON)

# Compiler settings
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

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

if(ENABLE_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
