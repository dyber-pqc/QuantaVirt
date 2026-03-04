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
file(GLOB_RECURSE COMPLIANCE_TESTS ${CMAKE_CURRENT_SOURCE_DIR}/compliance/*.c)
foreach(test_source ${COMPLIANCE_TESTS})
    get_filename_component(test_name ${test_source} NAME_WE)
    add_executable(test_${test_name} ${test_source})
    target_include_directories(test_${test_name} PRIVATE ${TEST_INCLUDES})
    target_compile_definitions(test_${test_name} PRIVATE ${TEST_CFLAGS})
    add_test(NAME compliance_${test_name} COMMAND test_${test_name})
    set_tests_properties(compliance_${test_name} PROPERTIES LABELS "compliance")
endforeach()

# --- Performance Benchmarks ---
file(GLOB BENCH_TESTS ${CMAKE_CURRENT_SOURCE_DIR}/performance/*.c)
foreach(test_source ${BENCH_TESTS})
    get_filename_component(test_name ${test_source} NAME_WE)
    add_executable(${test_name} ${test_source})
    target_include_directories(${test_name} PRIVATE ${TEST_INCLUDES})
    target_compile_definitions(${test_name} PRIVATE ${TEST_CFLAGS})
    add_test(NAME bench_${test_name} COMMAND ${test_name})
    set_tests_properties(bench_${test_name} PROPERTIES LABELS "benchmark")
endforeach()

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
