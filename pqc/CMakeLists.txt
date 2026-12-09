# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Post-Quantum Cryptography

file(GLOB_RECURSE PQC_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/algorithms/**/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/crypto/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/fips/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/keystore/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/quac100/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/rng/*.c
    ${CMAKE_CURRENT_SOURCE_DIR}/oqs/*.c
)

# Vendored PQCA implementations (third_party/pqca, see VENDOR.md).
# mlkem-native and mldsa-native are compiled through the monobuild units
# pqc/algorithms/{mlkem,mldsa}/*_pqca.c (already in PQC_SOURCES); slhdsa-c's
# sources are compiled directly, with its generic hash symbols renamed.
set(PQCA_DIR ${CMAKE_SOURCE_DIR}/third_party/pqca)
set(SLHDSA_C_SOURCES
    ${PQCA_DIR}/slhdsa-c/sha2_256.c
    ${PQCA_DIR}/slhdsa-c/sha2_512.c
    ${PQCA_DIR}/slhdsa-c/sha3_api.c
    ${PQCA_DIR}/slhdsa-c/sha3_f1600.c
    ${PQCA_DIR}/slhdsa-c/slh_dsa.c
    ${PQCA_DIR}/slhdsa-c/slh_sha2.c
    ${PQCA_DIR}/slhdsa-c/slh_shake.c
)

add_library(quantavirt_pqc STATIC ${PQC_SOURCES} ${SLHDSA_C_SOURCES})

set_source_files_properties(
    ${CMAKE_CURRENT_SOURCE_DIR}/algorithms/mlkem/mlkem_pqca.c
    PROPERTIES INCLUDE_DIRECTORIES
        "${PQCA_DIR}/mlkem-native/mlkem;${CMAKE_CURRENT_SOURCE_DIR}/algorithms/mlkem")
set_source_files_properties(
    ${CMAKE_CURRENT_SOURCE_DIR}/algorithms/mldsa/mldsa_pqca.c
    PROPERTIES INCLUDE_DIRECTORIES
        "${PQCA_DIR}/mldsa-native/mldsa;${CMAKE_CURRENT_SOURCE_DIR}/algorithms/mldsa")
set_source_files_properties(
    ${SLHDSA_C_SOURCES}
    ${CMAKE_CURRENT_SOURCE_DIR}/algorithms/slhdsa/slhdsa_api.c
    PROPERTIES
        INCLUDE_DIRECTORIES "${PQCA_DIR}/slhdsa-c"
        COMPILE_OPTIONS "-include;${CMAKE_CURRENT_SOURCE_DIR}/algorithms/slhdsa/qv_slhdsa_namespace.h")

# Disable _FORTIFY_SOURCE for bare-metal builds — the fortified libc
# functions (__memcpy_chk, __printf_chk, etc.) are not available in
# the kernel environment and cause linker/runtime issues.
if(QUANTAVIRT_KERNEL)
    target_compile_options(quantavirt_pqc PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
endif()

target_include_directories(quantavirt_pqc PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_include_directories(quantavirt_pqc PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/boot/include
)

# ---------------------------------------------------------------------------
# Optional liboqs integration
# When liboqs is installed, the OQS adapter delegates to the OQS reference
# implementations.  Otherwise, the adapter falls back to QuantaVirt's
# built-in ML-KEM / ML-DSA code.
# ---------------------------------------------------------------------------
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(OQS QUIET liboqs)
endif()
if(OQS_FOUND)
    target_compile_definitions(quantavirt_pqc PRIVATE HAVE_LIBOQS)
    target_include_directories(quantavirt_pqc PRIVATE ${OQS_INCLUDE_DIRS})
    target_link_libraries(quantavirt_pqc ${OQS_LIBRARIES})
    message(STATUS "liboqs found — using OQS reference implementations")
else()
    message(STATUS "liboqs NOT found — using built-in PQC implementations")
endif()
