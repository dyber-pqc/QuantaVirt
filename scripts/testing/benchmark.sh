#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt - Type 1 Bare-Metal Hypervisor with Post-Quantum Cryptography
# Benchmark Runner Script

set -euo pipefail

readonly PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
readonly BUILD_DIR="${PROJECT_ROOT}/build"
readonly RESULTS_FILE="${PROJECT_ROOT}/benchmark_results.json"

# Benchmark categories
RUN_CRYPTO=false
RUN_VMENTRY=false
RUN_MEMORY=false
RUN_IO=false
ITERATIONS=100
COMPARE_FILE=""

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

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --crypto             Run PQC cryptography benchmarks
  --vmentry            Run VM entry/exit latency benchmarks
  --memory             Run memory allocation benchmarks
  --io                 Run I/O throughput benchmarks
  --all                Run all benchmark categories
  --iterations N       Number of iterations per benchmark (default: 100)
  --compare FILE       Compare results with a baseline JSON file
  --help               Show this help message

Results are saved to benchmark_results.json.
EOF
    exit 0
}

# --- Argument Parsing ---

while [[ $# -gt 0 ]]; do
    case "$1" in
        --crypto)     RUN_CRYPTO=true; shift ;;
        --vmentry)    RUN_VMENTRY=true; shift ;;
        --memory)     RUN_MEMORY=true; shift ;;
        --io)         RUN_IO=true; shift ;;
        --all)        RUN_CRYPTO=true; RUN_VMENTRY=true; RUN_MEMORY=true; RUN_IO=true; shift ;;
        --iterations) ITERATIONS="$2"; shift 2 ;;
        --compare)    COMPARE_FILE="$2"; shift 2 ;;
        --help)       usage ;;
        *)            echo "Unknown option: $1"; usage ;;
    esac
done

if ! ${RUN_CRYPTO} && ! ${RUN_VMENTRY} && ! ${RUN_MEMORY} && ! ${RUN_IO}; then
    echo "Error: No benchmark category specified."
    echo ""
    usage
fi

# --- Build ---

build_benchmarks() {
    log_info "Building benchmark binaries..."
    mkdir -p "${BUILD_DIR}"
    cd "${BUILD_DIR}"
    cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_BENCHMARKS=ON ..
    make -j"$(nproc)" benchmarks
    cd "${PROJECT_ROOT}"
    log_ok "Build complete."
}

# --- Benchmark Execution ---

# Initialize results JSON
RESULTS='{"timestamp":"'"$(date -Iseconds)"'","iterations":'"${ITERATIONS}"',"benchmarks":[]}'

run_bench() {
    local name="$1"
    local binary="$2"
    local args="${3:-}"

    log_info "Running: ${name} (${ITERATIONS} iterations)..."

    local output
    output=$("${BUILD_DIR}/bench/${binary}" --iterations "${ITERATIONS}" ${args} --json 2>&1) || {
        log_warn "Benchmark '${name}' returned non-zero; results may be partial."
    }

    # Extract metrics from JSON output
    local min avg max p99
    min=$(echo "${output}" | jq -r '.min_ns // 0')
    avg=$(echo "${output}" | jq -r '.avg_ns // 0')
    max=$(echo "${output}" | jq -r '.max_ns // 0')
    p99=$(echo "${output}" | jq -r '.p99_ns // 0')

    # Append to results
    local entry
    entry=$(jq -n \
        --arg name "${name}" \
        --argjson iterations "${ITERATIONS}" \
        --argjson min "${min}" \
        --argjson avg "${avg}" \
        --argjson max "${max}" \
        --argjson p99 "${p99}" \
        '{name: $name, iterations: $iterations, min_ns: $min, avg_ns: $avg, max_ns: $max, p99_ns: $p99}')

    RESULTS=$(echo "${RESULTS}" | jq --argjson e "${entry}" '.benchmarks += [$e]')
}

format_ns() {
    local ns=$1
    if (( ns >= 1000000000 )); then
        printf "%.2f s" "$(echo "scale=2; ${ns}/1000000000" | bc)"
    elif (( ns >= 1000000 )); then
        printf "%.2f ms" "$(echo "scale=2; ${ns}/1000000" | bc)"
    elif (( ns >= 1000 )); then
        printf "%.2f us" "$(echo "scale=2; ${ns}/1000" | bc)"
    else
        printf "%d ns" "${ns}"
    fi
}

print_results_table() {
    echo ""
    echo -e "${BOLD}=========================================================================${NC}"
    printf "${BOLD}%-30s %8s %10s %10s %10s %10s${NC}\n" \
        "Benchmark" "Iters" "Min" "Avg" "Max" "P99"
    echo -e "${BOLD}=========================================================================${NC}"

    local count
    count=$(echo "${RESULTS}" | jq '.benchmarks | length')

    for (( i=0; i<count; i++ )); do
        local name iters min avg max p99
        name=$(echo "${RESULTS}" | jq -r ".benchmarks[${i}].name")
        iters=$(echo "${RESULTS}" | jq -r ".benchmarks[${i}].iterations")
        min=$(echo "${RESULTS}" | jq -r ".benchmarks[${i}].min_ns")
        avg=$(echo "${RESULTS}" | jq -r ".benchmarks[${i}].avg_ns")
        max=$(echo "${RESULTS}" | jq -r ".benchmarks[${i}].max_ns")
        p99=$(echo "${RESULTS}" | jq -r ".benchmarks[${i}].p99_ns")

        printf "%-30s %8d %10s %10s %10s %10s\n" \
            "${name}" "${iters}" \
            "$(format_ns "${min}")" "$(format_ns "${avg}")" \
            "$(format_ns "${max}")" "$(format_ns "${p99}")"
    done

    echo "========================================================================="
}

compare_with_baseline() {
    if [[ -z "${COMPARE_FILE}" ]]; then
        return
    fi

    if [[ ! -f "${COMPARE_FILE}" ]]; then
        log_warn "Baseline file not found: ${COMPARE_FILE}"
        return
    fi

    echo ""
    echo -e "${BOLD}Comparison with baseline: ${COMPARE_FILE}${NC}"
    echo "========================================================================="
    printf "${BOLD}%-30s %12s %12s %10s${NC}\n" "Benchmark" "Baseline" "Current" "Change"
    echo "========================================================================="

    local count
    count=$(echo "${RESULTS}" | jq '.benchmarks | length')

    for (( i=0; i<count; i++ )); do
        local name current_avg baseline_avg
        name=$(echo "${RESULTS}" | jq -r ".benchmarks[${i}].name")
        current_avg=$(echo "${RESULTS}" | jq -r ".benchmarks[${i}].avg_ns")
        baseline_avg=$(jq -r --arg n "${name}" '.benchmarks[] | select(.name == $n) | .avg_ns // 0' "${COMPARE_FILE}")

        if [[ "${baseline_avg}" == "0" ]] || [[ -z "${baseline_avg}" ]]; then
            printf "%-30s %12s %12s %10s\n" "${name}" "N/A" "$(format_ns "${current_avg}")" "new"
            continue
        fi

        local pct_change
        pct_change=$(echo "scale=1; (${current_avg} - ${baseline_avg}) * 100 / ${baseline_avg}" | bc)
        local color="${NC}"
        if (( $(echo "${pct_change} > 5" | bc -l) )); then
            color="${RED}"
        elif (( $(echo "${pct_change} < -5" | bc -l) )); then
            color="${GREEN}"
        fi

        printf "%-30s %12s %12s ${color}%+9.1f%%${NC}\n" \
            "${name}" "$(format_ns "${baseline_avg}")" "$(format_ns "${current_avg}")" "${pct_change}"
    done

    echo "========================================================================="
}

# --- Main ---

main() {
    echo "========================================="
    echo " QuantaVirt Benchmark Runner"
    echo "========================================="
    echo ""

    build_benchmarks

    if ${RUN_CRYPTO}; then
        run_bench "pqc_keygen_ml_kem_768"     "bench_crypto" "--suite keygen"
        run_bench "pqc_encapsulate_ml_kem_768" "bench_crypto" "--suite encapsulate"
        run_bench "pqc_decapsulate_ml_kem_768" "bench_crypto" "--suite decapsulate"
        run_bench "pqc_sign_ml_dsa_65"         "bench_crypto" "--suite sign"
        run_bench "pqc_verify_ml_dsa_65"       "bench_crypto" "--suite verify"
    fi

    if ${RUN_VMENTRY}; then
        run_bench "vm_entry_exit_null"         "bench_vmentry" "--suite null"
        run_bench "vm_entry_exit_hypercall"    "bench_vmentry" "--suite hypercall"
        run_bench "vm_entry_exit_io"           "bench_vmentry" "--suite io"
    fi

    if ${RUN_MEMORY}; then
        run_bench "ept_map_4k_page"            "bench_memory" "--suite map4k"
        run_bench "ept_map_2m_page"            "bench_memory" "--suite map2m"
        run_bench "memory_alloc_page"          "bench_memory" "--suite alloc"
    fi

    if ${RUN_IO}; then
        run_bench "virtio_blk_read_4k"         "bench_io" "--suite read4k"
        run_bench "virtio_blk_write_4k"        "bench_io" "--suite write4k"
        run_bench "virtio_net_throughput"       "bench_io" "--suite net"
    fi

    # Save results to file
    echo "${RESULTS}" | jq '.' > "${RESULTS_FILE}"
    log_ok "Results saved to ${RESULTS_FILE}"

    print_results_table
    compare_with_baseline

    echo ""
    log_ok "Benchmarks complete."
}

main "$@"
