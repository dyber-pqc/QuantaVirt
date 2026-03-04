#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt - Type 1 Bare-Metal Hypervisor with Post-Quantum Cryptography
# Code Coverage Script

set -euo pipefail

readonly PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
readonly BUILD_DIR="${PROJECT_ROOT}/build-coverage"
readonly COVERAGE_DIR="${PROJECT_ROOT}/coverage_report"

# --- Helper Functions ---

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC}  $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }

die() { log_error "$@"; exit 1; }

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --html       Generate HTML coverage report (default: on)
  --no-html    Skip HTML report generation
  --open       Open HTML report in browser after generation
  --help       Show this help message

Generates code coverage for both C/C++ (gcov/lcov) and Rust (cargo-tarpaulin).
EOF
    exit 0
}

GENERATE_HTML=true
OPEN_REPORT=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --html)    GENERATE_HTML=true; shift ;;
        --no-html) GENERATE_HTML=false; shift ;;
        --open)    OPEN_REPORT=true; shift ;;
        --help)    usage ;;
        *)         die "Unknown option: $1" ;;
    esac
done

# --- Prerequisite Checks ---

check_tools() {
    local missing=()

    if ! command -v gcov &>/dev/null; then
        missing+=("gcov")
    fi
    if ! command -v lcov &>/dev/null; then
        missing+=("lcov (apt install lcov / dnf install lcov)")
    fi
    if ! command -v genhtml &>/dev/null; then
        missing+=("genhtml (part of lcov package)")
    fi
    if ! command -v cargo &>/dev/null; then
        missing+=("cargo (Rust toolchain)")
    fi

    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing required tools:"
        for tool in "${missing[@]}"; do
            echo "  - ${tool}"
        done
        die "Install missing tools and re-run."
    fi

    # Check for cargo-tarpaulin
    if ! cargo tarpaulin --version &>/dev/null; then
        log_warn "cargo-tarpaulin not found. Installing..."
        cargo install cargo-tarpaulin
    fi

    log_ok "All prerequisite tools available."
}

# --- C/C++ Coverage ---

build_with_coverage() {
    log_info "Building C/C++ with coverage instrumentation..."
    rm -rf "${BUILD_DIR}"
    mkdir -p "${BUILD_DIR}"
    cd "${BUILD_DIR}"
    cmake -DCMAKE_BUILD_TYPE=Debug \
          -DCMAKE_C_FLAGS="--coverage -fprofile-arcs -ftest-coverage" \
          -DCMAKE_CXX_FLAGS="--coverage -fprofile-arcs -ftest-coverage" \
          -DBUILD_TESTS=ON \
          "${PROJECT_ROOT}"
    make -j"$(nproc)"
    cd "${PROJECT_ROOT}"
    log_ok "Coverage build complete."
}

run_c_tests() {
    log_info "Running C/C++ tests for coverage..."
    cd "${BUILD_DIR}"
    ctest --output-on-failure || log_warn "Some C/C++ tests failed; coverage may be partial."
    cd "${PROJECT_ROOT}"
    log_ok "C/C++ tests executed."
}

generate_c_coverage() {
    log_info "Generating C/C++ coverage data..."
    mkdir -p "${COVERAGE_DIR}"

    # Capture coverage data
    lcov --capture \
         --directory "${BUILD_DIR}" \
         --output-file "${COVERAGE_DIR}/c_coverage.info" \
         --quiet

    # Remove external/system headers
    lcov --remove "${COVERAGE_DIR}/c_coverage.info" \
         '/usr/*' \
         '*/test/*' \
         '*/tests/*' \
         '*/third_party/*' \
         --output-file "${COVERAGE_DIR}/c_coverage_filtered.info" \
         --quiet

    log_ok "C/C++ coverage data generated."
}

# --- Rust Coverage ---

generate_rust_coverage() {
    log_info "Running Rust tests with cargo-tarpaulin..."
    cd "${PROJECT_ROOT}"

    cargo tarpaulin \
        --workspace \
        --out Json Lcov \
        --output-dir "${COVERAGE_DIR}" \
        --skip-clean \
        --timeout 300 \
        2>&1 | tail -5

    # Rename tarpaulin output for clarity
    if [[ -f "${COVERAGE_DIR}/lcov.info" ]]; then
        mv "${COVERAGE_DIR}/lcov.info" "${COVERAGE_DIR}/rust_coverage.info"
    fi

    log_ok "Rust coverage data generated."
}

# --- Combined Report ---

generate_html_report() {
    if ! ${GENERATE_HTML}; then
        return
    fi

    log_info "Generating combined HTML coverage report..."

    # Merge C and Rust lcov data if both exist
    local lcov_args=()
    if [[ -f "${COVERAGE_DIR}/c_coverage_filtered.info" ]]; then
        lcov_args+=("--add-tracefile" "${COVERAGE_DIR}/c_coverage_filtered.info")
    fi
    if [[ -f "${COVERAGE_DIR}/rust_coverage.info" ]]; then
        lcov_args+=("--add-tracefile" "${COVERAGE_DIR}/rust_coverage.info")
    fi

    if [[ ${#lcov_args[@]} -gt 0 ]]; then
        lcov "${lcov_args[@]}" \
             --output-file "${COVERAGE_DIR}/combined_coverage.info" \
             --quiet

        genhtml "${COVERAGE_DIR}/combined_coverage.info" \
                --output-directory "${COVERAGE_DIR}/html" \
                --title "QuantaVirt Code Coverage" \
                --legend \
                --quiet
        log_ok "HTML report generated at ${COVERAGE_DIR}/html/index.html"
    else
        log_warn "No coverage data files found; skipping HTML report."
    fi
}

print_summary() {
    echo ""
    echo -e "${BOLD}=========================================${NC}"
    echo -e "${BOLD} Coverage Summary${NC}"
    echo -e "${BOLD}=========================================${NC}"

    # C/C++ summary
    if [[ -f "${COVERAGE_DIR}/c_coverage_filtered.info" ]]; then
        local c_data
        c_data=$(lcov --summary "${COVERAGE_DIR}/c_coverage_filtered.info" 2>&1)
        local c_lines c_covered c_pct
        c_lines=$(echo "${c_data}" | grep -oP 'lines\.*: \K[\d.]+' | head -1 || echo "0")
        echo ""
        echo " C/C++ Coverage:"
        echo "${c_data}" | grep -E '(lines|functions|branches)' | sed 's/^/   /'
    fi

    # Rust summary
    if [[ -f "${COVERAGE_DIR}/tarpaulin-report.json" ]]; then
        local rust_covered rust_total rust_pct
        rust_covered=$(jq '[.files[].covered] | add // 0' "${COVERAGE_DIR}/tarpaulin-report.json")
        rust_total=$(jq '[.files[].coverable] | add // 0' "${COVERAGE_DIR}/tarpaulin-report.json")
        if [[ ${rust_total} -gt 0 ]]; then
            rust_pct=$(echo "scale=1; ${rust_covered} * 100 / ${rust_total}" | bc)
        else
            rust_pct="0.0"
        fi
        echo ""
        echo " Rust Coverage:"
        echo "   Lines:    ${rust_covered} / ${rust_total} (${rust_pct}%)"
    fi

    echo ""
    echo -e "${BOLD}=========================================${NC}"
    echo " Report: ${COVERAGE_DIR}/html/index.html"
    echo -e "${BOLD}=========================================${NC}"
    echo ""
}

open_report() {
    if ${OPEN_REPORT} && [[ -f "${COVERAGE_DIR}/html/index.html" ]]; then
        log_info "Opening coverage report in browser..."
        if command -v xdg-open &>/dev/null; then
            xdg-open "${COVERAGE_DIR}/html/index.html"
        elif command -v open &>/dev/null; then
            open "${COVERAGE_DIR}/html/index.html"
        else
            log_warn "Could not detect browser opener. Open manually: ${COVERAGE_DIR}/html/index.html"
        fi
    fi
}

# --- Main ---

main() {
    echo "========================================="
    echo " QuantaVirt Code Coverage"
    echo "========================================="
    echo ""

    check_tools

    # C/C++ coverage
    build_with_coverage
    run_c_tests
    generate_c_coverage

    # Rust coverage
    generate_rust_coverage

    # Combined report
    generate_html_report
    print_summary
    open_report

    log_ok "Coverage analysis complete."
}

main "$@"
