# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# QuantaVirt Test Suite

# Include directories for tests
set(TEST_INCLUDES
    ${CMAKE_SOURCE_DIR}/hypervisor/include
    ${CMAKE_SOURCE_DIR}/boot/include
    ${CMAKE_SOURCE_DIR}/pqc
    ${CMAKE_SOURCE_DIR}/devices
    ${CMAKE_SOURCE_DIR}/security
    ${CMAKE_SOURCE_DIR}/migration
    ${CMAKE_SOURCE_DIR}/management
)

# Common test compile flags
set(TEST_CFLAGS -DQUANTAVIRT_TEST)

# --- Unit Tests ---
file(GLOB UNIT_TESTS ${CMAKE_CURRENT_SOURCE_DIR}/unit/*.c)
foreach(test_source ${UNIT_TESTS})
    get_filename_component(test_name ${test_source} NAME_WE)
    add_executable(test_${test_name} ${test_source})
    target_include_directories(test_${test_name} PRIVATE ${TEST_INCLUDES})
    target_compile_definitions(test_${test_name} PRIVATE ${TEST_CFLAGS})
    add_test(NAME unit_${test_name} COMMAND test_${test_name})
    set_tests_properties(unit_${test_name} PROPERTIES LABELS "unit")
    # The AArch64 tests compile hypervisor/arch/aarch64 sources on the build
    # host (tests/unit/aarch64_host.h): hold them to the same -Werror as
    # the cross build, so a warning there cannot hide behind the host build.
    if(test_name MATCHES "^test_aarch64_")
        # (clang does not know the project's gcc-only -Wno-builtin-...)
        target_compile_options(test_${test_name} PRIVATE -Werror
            $<$<C_COMPILER_ID:Clang>:-Wno-unknown-warning-option>)
    endif()
endforeach()

# --- Integration Tests ---
file(GLOB INTEG_TESTS ${CMAKE_CURRENT_SOURCE_DIR}/integration/*.c)
foreach(test_source ${INTEG_TESTS})
    get_filename_component(test_name ${test_source} NAME_WE)
    add_executable(test_${test_name} ${test_source})
    target_include_directories(test_${test_name} PRIVATE ${TEST_INCLUDES})
    target_compile_definitions(test_${test_name} PRIVATE ${TEST_CFLAGS})
    add_test(NAME integration_${test_name} COMMAND test_${test_name})
    set_tests_properties(integration_${test_name} PROPERTIES LABELS "integration")
endforeach()

# --- Compliance Tests ---
# Known-answer tests against NIST's ACVP vectors, linked against the real
# PQC library (quantavirt_pqc), not test doubles.
file(GLOB_RECURSE COMPLIANCE_TESTS ${CMAKE_CURRENT_SOURCE_DIR}/compliance/*.c)
foreach(test_source ${COMPLIANCE_TESTS})
    get_filename_component(test_name ${test_source} NAME_WE)
    get_filename_component(test_dir ${test_source} DIRECTORY)
    add_executable(test_${test_name} ${test_source})
    target_include_directories(test_${test_name} PRIVATE ${TEST_INCLUDES} ${test_dir})
    target_compile_definitions(test_${test_name} PRIVATE ${TEST_CFLAGS})
    target_link_libraries(test_${test_name} PRIVATE quantavirt_pqc)
    add_test(NAME compliance_${test_name} COMMAND test_${test_name})
    set_tests_properties(compliance_${test_name} PROPERTIES LABELS "compliance")
endforeach()

# --- Performance Benchmarks ---
# Real benchmarks live in tools/pqc-bench (host PQC timing) and in the
# hypervisor's self-tests ([BENCH] lines); scripts/testing/benchmark.sh
# runs and collects them. The old tests/performance programs reported
# made-up cycle counts and were removed.

# --- Fuzz Tests ---
file(GLOB FUZZ_TESTS ${CMAKE_CURRENT_SOURCE_DIR}/fuzzing/*.c)
foreach(test_source ${FUZZ_TESTS})
    get_filename_component(test_name ${test_source} NAME_WE)
    add_executable(${test_name} ${test_source})
    target_include_directories(${test_name} PRIVATE ${TEST_INCLUDES})
    target_compile_definitions(${test_name} PRIVATE ${TEST_CFLAGS})
    add_test(NAME fuzz_${test_name} COMMAND ${test_name})
    set_tests_properties(fuzz_${test_name} PROPERTIES LABELS "fuzzing")
endforeach()
