#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt - Type 1 Bare-Metal Hypervisor with Post-Quantum Cryptography
# Test Runner Script

set -euo pipefail

readonly PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
readonly BUILD_DIR="${PROJECT_ROOT}/build"

# Test categories
RUN_UNIT=false
RUN_INTEGRATION=false
RUN_COMPLIANCE=false
VERBOSE=false

# Counters
TOTAL=0
PASSED=0
FAILED=0
SKIPPED=0

# --- Helper Functions ---

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC}  $*"; }
log_pass()  { echo -e "${GREEN}[PASS]${NC}  $*"; }
log_fail()  { echo -e "${RED}[FAIL]${NC}  $*"; }
log_skip()  { echo -e "${YELLOW}[SKIP]${NC}  $*"; }

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --unit          Run unit tests
  --integration   Run integration tests
  --compliance    Run PQC compliance tests
  --all           Run all test categories
  --verbose       Enable verbose test output
  --help          Show this help message

At least one test category must be specified.
EOF
    exit 0
}

# --- Argument Parsing ---

while [[ $# -gt 0 ]]; do
    case "$1" in
        --unit)        RUN_UNIT=true; shift ;;
        --integration) RUN_INTEGRATION=true; shift ;;
        --compliance)  RUN_COMPLIANCE=true; shift ;;
        --all)         RUN_UNIT=true; RUN_INTEGRATION=true; RUN_COMPLIANCE=true; shift ;;
        --verbose)     VERBOSE=true; shift ;;
        --help)        usage ;;
        *)             echo "Unknown option: $1"; usage ;;
    esac
done

if ! ${RUN_UNIT} && ! ${RUN_INTEGRATION} && ! ${RUN_COMPLIANCE}; then
    echo "Error: No test category specified. Use --unit, --integration, --compliance, or --all."
    echo ""
    usage
fi

# --- Build Test Binaries ---

build_tests() {
    log_info "Building test binaries..."
    mkdir -p "${BUILD_DIR}"
    cd "${BUILD_DIR}"
    cmake -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON ..
    make -j"$(nproc)"
    cd "${PROJECT_ROOT}"
    log_info "Build complete."
}

# --- Test Execution Helpers ---

CTEST_VERBOSE_FLAG=""
CARGO_VERBOSE_FLAG=""
if ${VERBOSE}; then
    CTEST_VERBOSE_FLAG="--verbose"
    CARGO_VERBOSE_FLAG="--verbose"
fi

run_ctest_category() {
    local label="$1"
    local display_name="$2"

    log_info "Running ${display_name}..."

    local output
    local exit_code=0
    output=$(cd "${BUILD_DIR}" && ctest --label-regex "${label}" --output-on-failure ${CTEST_VERBOSE_FLAG} 2>&1) || exit_code=$?

    # Parse ctest output for counts
    local test_count passed failed
    test_count=$(echo "${output}" | grep -oP '\d+ tests?' | head -1 | grep -oP '\d+' || echo "0")
    passed=$(echo "${output}" | grep -oP '\d+ tests? passed' | grep -oP '\d+' || echo "0")
    failed=$(echo "${output}" | grep -oP '\d+ tests? failed' | grep -oP '\d+' || echo "0")

    TOTAL=$((TOTAL + test_count))
    PASSED=$((PASSED + passed))
    FAILED=$((FAILED + failed))

    if [[ ${exit_code} -eq 0 ]]; then
        log_pass "${display_name}: ${passed}/${test_count} passed"
    else
        log_fail "${display_name}: ${failed}/${test_count} failed"
        if ${VERBOSE}; then
            echo "${output}"
        fi
    fi

    return ${exit_code}
}

run_cargo_tests() {
    local category="$1"
    local display_name="$2"
    local filter="${3:-}"

    log_info "Running Rust ${display_name}..."

    local cargo_args="--workspace"
    if [[ -n "${filter}" ]]; then
        cargo_args="${cargo_args} --test ${filter}"
    fi

    local output
    local exit_code=0
    output=$(cd "${PROJECT_ROOT}" && cargo test ${cargo_args} ${CARGO_VERBOSE_FLAG} 2>&1) || exit_code=$?

    # Parse cargo test output
    local test_count passed failed ignored
    test_count=$(echo "${output}" | grep -oP 'running \K\d+' | awk '{s+=$1} END {print s+0}')
    passed=$(echo "${output}" | grep -oP '(\d+) passed' | grep -oP '\d+' | awk '{s+=$1} END {print s+0}')
    failed=$(echo "${output}" | grep -oP '(\d+) failed' | grep -oP '\d+' | awk '{s+=$1} END {print s+0}')
    ignored=$(echo "${output}" | grep -oP '(\d+) ignored' | grep -oP '\d+' | awk '{s+=$1} END {print s+0}')

    TOTAL=$((TOTAL + test_count))
    PASSED=$((PASSED + passed))
    FAILED=$((FAILED + failed))
    SKIPPED=$((SKIPPED + ignored))

    if [[ ${exit_code} -eq 0 ]]; then
        log_pass "Rust ${display_name}: ${passed}/${test_count} passed (${ignored} ignored)"
    else
        log_fail "Rust ${display_name}: ${failed}/${test_count} failed"
        if ${VERBOSE}; then
            echo "${output}"
        fi
    fi

    return ${exit_code}
}

# --- Main ---

main() {
    echo "========================================="
    echo " QuantaVirt Test Runner"
    echo "========================================="
    echo ""

    local any_failures=false

    build_tests

    if ${RUN_UNIT}; then
        run_ctest_category "unit" "C/C++ unit tests" || any_failures=true
        run_cargo_tests "unit" "unit tests" "" || any_failures=true
    fi

    if ${RUN_INTEGRATION}; then
        run_ctest_category "integration" "C/C++ integration tests" || any_failures=true
        run_cargo_tests "integration" "integration tests" "integration_*" || any_failures=true
    fi

    if ${RUN_COMPLIANCE}; then
        run_ctest_category "compliance" "PQC compliance tests" || any_failures=true
        run_cargo_tests "compliance" "compliance tests" "compliance_*" || any_failures=true
    fi

    # --- Summary ---
    echo ""
    echo "========================================="
    echo " Test Summary"
    echo "========================================="
    echo -e " Total:   ${TOTAL}"
    echo -e " ${GREEN}Passed:  ${PASSED}${NC}"
    echo -e " ${RED}Failed:  ${FAILED}${NC}"
    echo -e " ${YELLOW}Skipped: ${SKIPPED}${NC}"
    echo "========================================="

    if ${any_failures}; then
        echo ""
        log_fail "Some tests failed. See output above for details."
        exit 1
    else
        echo ""
        log_pass "All tests passed."
        exit 0
    fi
}

main "$@"
