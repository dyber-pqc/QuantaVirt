cmake_minimum_required(VERSION 3.20)
project(QuantaVirt VERSION 1.5.0 LANGUAGES C)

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
    # Freestanding kernel build - no libc.
    # Stack protector: the canary is the global __stack_chk_guard
    # (kernel/stubs.c, randomised by boot/common/stack_protector.c), not the
    # %fs:40 TLS slot gcc uses by default for x86_64 Linux targets: the
    # kernel has no TLS and its FS base is not set up for one.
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
        -fstack-protector-strong
        -mstack-protector-guard=global
        -Wno-builtin-declaration-mismatch
        -Wno-unused-function
        -Wno-unused-variable
        -Wno-unused-parameter
    )
    add_compile_definitions(QUANTAVIRT_KERNEL)

    # Retpolines (Spectre v2): every indirect call and jump in C code goes
    # through a thunk that the indirect branch predictor cannot steer. This
    # covers CPUs where IBRS is missing or not enabled on every exit
    # (security/side_channel). -fcf-protection is off because GCC cannot
    # combine it with -mindirect-branch, and the hypervisor does not enable
    # CET. Checked in CI by scripts/testing/check-kernel-retpoline.sh.
    option(QV_RETPOLINE "Build the kernel with retpolines" ON)
    if(QV_RETPOLINE AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
        add_compile_options(
            -mindirect-branch=thunk
            -mindirect-branch-register
            -fcf-protection=none
        )
        add_compile_definitions(QV_RETPOLINE=1)
    endif()

    # Retbleed (return-instruction speculation, AMD Zen 1/1+/2 and Hygon).
    # Every C RET always goes through one return thunk
    # (-mfunction-return=thunk-extern, boot/common/retbleed.asm); boot
    # untrains it on each VM exit on affected CPUs only, with STIBP under
    # SMT (security/side_channel), as Linux's retbleed=unret. Elsewhere it
    # costs ~1.4 cycles per return. The RSB fill on VM exit is unconditional.
    # SRSO (Inception, AMD Zen 1-4): boot points the same thunk at a
    # safe-RET thunk, or IBPBs on every VM exit, as Linux chooses
    # (security/side_channel/srso_select.h).
    #   thunk - the kernel
    #   count - measurement only: the thunk counts C returns, so the
    #           benchmarks report returns per VM exit (no untraining)
    # Measured cost: .github/workflows/retbleed-bench.yml.
    set(QV_RETBLEED "thunk" CACHE STRING "Return thunk: thunk, or count (measurement only)")
    set_property(CACHE QV_RETBLEED PROPERTY STRINGS thunk count)
    set(QV_NASM_DEFINES "")
    if(QV_RETBLEED STREQUAL "thunk")
        add_compile_options(-mfunction-return=thunk-extern -fcf-protection=none)
        add_compile_definitions(QV_RETBLEED_THUNK=1)
        set(QV_NASM_DEFINES "-DQV_RETBLEED_THUNK")
    elseif(QV_RETBLEED STREQUAL "count")
        add_compile_options(-mfunction-return=thunk-extern -fcf-protection=none)
        add_compile_definitions(QV_RETBLEED_COUNT=1)
        set(QV_NASM_DEFINES "-DQV_RETBLEED_COUNT")
    else()
        message(FATAL_ERROR "QV_RETBLEED must be thunk or count (got '${QV_RETBLEED}')")
    endif()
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

# Linux packages (.deb/.rpm) are not built with CPack: the CMake tree has no
# install() rules for what a host needs, so CPack produced an empty package.
# They are built from the Rust binaries by packaging/linux/build-packages.sh.
