#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt benchmark runner. Every number it reports is measured:
#
#   - PQC: tools/pqc-bench times the in-tree ML-KEM-768, ML-DSA-65 and
#     SHA3-512 code on this CPU (median / p99 ns, TSC cycles).
#   - VM exits: the hypervisor's self-tests time 1000 CPUID exits and print
#     "[BENCH] svm_cpuid_exit_roundtrip_cycles=N" (or vmx_...). Pass the
#     serial log of a boot with --serial-log. Only a bare-metal boot gives
#     meaningful numbers; under QEMU TCG or Bochs they measure the emulator,
#     and under KVM they measure nested virtualization.
#
# Usage: benchmark.sh [--iterations N] [--serial-log FILE] [--compare BASELINE.json]
#                     [--output FILE]
#
# Results go to benchmark_results.json (or --output). With --compare, each
# PQC median is compared with the baseline and the script exits 1 if any
# regressed by more than 10%.

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ITERATIONS=200
SERIAL_LOG=""
COMPARE_FILE=""
OUTPUT="$PROJECT_ROOT/benchmark_results.json"

usage() { sed -n '4,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iterations) ITERATIONS="$2"; shift 2 ;;
        --serial-log) SERIAL_LOG="$2"; shift 2 ;;
        --compare)    COMPARE_FILE="$2"; shift 2 ;;
        --output)     OUTPUT="$2"; shift 2 ;;
        --help|-h)    usage ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }

echo "== Building tools/pqc-bench"
make -s -C "$PROJECT_ROOT/tools/pqc-bench" bench-pqc

echo "== PQC (in-tree implementation, $ITERATIONS iterations)"
"$PROJECT_ROOT/tools/pqc-bench/bench-pqc" --iterations "$ITERATIONS"
PQC_JSON="$("$PROJECT_ROOT/tools/pqc-bench/bench-pqc" --iterations "$ITERATIONS" --json)"

EXITS=""
if [[ -n "$SERIAL_LOG" ]]; then
    EXITS="$(grep -oE '(svm|vmx)_cpuid_exit_roundtrip_cycles=[0-9]+' "$SERIAL_LOG" || true)"
    if [[ -z "$EXITS" ]]; then
        echo "warning: no [BENCH] lines in $SERIAL_LOG" >&2
    else
        echo "== VM exits (from $SERIAL_LOG)"
        echo "$EXITS"
    fi
fi

PQC_JSON="$PQC_JSON" EXITS="$EXITS" python3 - "$OUTPUT" "$COMPARE_FILE" <<'PY'
import json, os, platform, sys
out, baseline = sys.argv[1], sys.argv[2]
pqc = json.loads(os.environ["PQC_JSON"])
cpu = "unknown"
try:
    for line in open("/proc/cpuinfo"):
        if line.startswith("model name"):
            cpu = line.split(":", 1)[1].strip(); break
except OSError:
    pass
exits = {}
for item in os.environ.get("EXITS", "").split():
    k, v = item.split("=")
    exits[k] = int(v)
result = {"host": {"cpu": cpu, "kernel": platform.release()},
          "pqc": pqc, "vm_exits": exits}
json.dump(result, open(out, "w"), indent=2)
print(f"== Results written to {out}")

if baseline:
    base = {r["name"]: r for r in json.load(open(baseline))["pqc"]["results"]}
    worst = 0.0
    print(f"{'operation':18} {'baseline ns':>12} {'now ns':>12} {'change':>8}")
    for r in pqc["results"]:
        b = base.get(r["name"])
        if not b:
            continue
        change = (r["ns_median"] - b["ns_median"]) / b["ns_median"] * 100
        worst = max(worst, change)
        print(f"{r['name']:18} {b['ns_median']:12} {r['ns_median']:12} {change:+7.1f}%")
    if worst > 10:
        print(f"Regression: {worst:.1f}% slower than baseline")
        sys.exit(1)
PY
