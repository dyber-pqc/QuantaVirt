#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
"""Summarize .github/workflows/retbleed-bench.yml's measurements as Markdown.

Reads, from the current directory: cpu.txt, ubench.txt (key=value lines from
bench.c), hv.csv (variant,accel,metric,value from the hypervisor's [BENCH]
lines) and linuxboot.txt (exits and seconds of a Linux boot under KVM).
"""
import csv
import os
import re
import statistics
from collections import defaultdict


def read(path):
    return open(path).read() if os.path.exists(path) else ""


def main():
    cpu = read("cpu.txt").strip() or "unknown CPU"

    ub = defaultdict(list)
    for line in read("ubench.txt").splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            ub[k].append(float(v))
    # Best (minimum) of the runs for timings; median for the frequency.
    u = {k: (statistics.median(v) if k == "ubench_tsc_mhz" else min(v)) for k, v in ub.items()}
    mhz = u.get("ubench_tsc_mhz", 0.0)
    plain = u.get("ubench_plain_call_return_tsc")
    ret_thunk = u["ubench_thunk_call_return_tsc"] - plain if plain is not None else None
    ret_inline = u["ubench_inline_call_return_tsc"] - plain if plain is not None else None
    untrain = u.get("ubench_untrain_call_tsc")

    hv = defaultdict(list)
    for row in csv.reader(read("hv.csv").splitlines()):
        if len(row) == 4:
            v, acc, k, val = row
            hv[(v, acc, k)].append(float(val))
    ibpbs = [x for (v, a, k), xs in hv.items() if k == "ibpb_cycles" and a == "kvm" for x in xs]
    ibpb = statistics.median(ibpbs) if ibpbs else None

    boots = []
    for line in read("linuxboot.txt").splitlines():
        d = dict(kv.split("=", 1) for kv in line.split())
        if d.get("reached_init") == "1" and int(d.get("linux_boot_exits", "0")) > 0:
            boots.append(d)
    exits = statistics.median(int(d["linux_boot_exits"]) for d in boots) if boots else None
    boot_s = statistics.median(float(d["linux_boot_seconds"]) for d in boots) if boots else None

    def ticks(x, fmt="{:.1f}"):
        return "-" if x is None else fmt.format(x)

    def ns(x):
        return "" if x is None or not mhz else f" ({x / mhz * 1000:.1f} ns)"

    print(f"## Results on {cpu} (TSC {mhz:.0f} MHz)\n")
    print("### Building blocks (native, TSC ticks, best of runs)\n")
    print("| | ticks |\n|---|---|")
    print(f"| one call + return, plain | {ticks(plain, '{:.2f}')} |")
    print(f"| extra per return, shared thunk (`-mfunction-return=thunk-extern`) | {ticks(ret_thunk, '{:+.2f}')} |")
    print(f"| extra per return, inline thunk (`-mfunction-return=thunk`, reference) | {ticks(ret_inline, '{:+.2f}')} |")
    print(f"| one untraining call | {ticks(untrain)}{ns(untrain)} |")
    print(f"| 32-entry RSB fill (reference) | {ticks(u.get('ubench_plain_rsb_fill32_tsc'))}{ns(u.get('ubench_plain_rsb_fill32_tsc'))} |")
    print(f"| one IBPB (hypervisor under KVM, write passed through) | {ticks(ibpb, '{:.0f}')}{ns(ibpb)} |")
    print()

    print("### Added per VM exit\n")
    print("| exit path | C returns per exit | thunk adds | ibpb adds (lower bound) |")
    print("|---|---|---|---|")
    per_exit = []
    for (v, acc, k), xs in sorted(hv.items()):
        m = re.match(r"(svm|vmx)_(\w+)_returns_per_exit$", k)
        if v != "count" or not m:
            continue
        r = statistics.median(xs)
        t = None if ret_thunk is None or untrain is None else r * max(ret_thunk, 0.0) + untrain
        if t is not None:
            per_exit.append(t)
        print(f"| {m.group(1).upper()} {m.group(2)} | {r:.1f} | {ticks(t, '{:.0f}')}{ns(t)} "
              f"| {ticks(ibpb, '{:.0f}')}{ns(ibpb)} |")
    print()

    if exits and per_exit and mhz:
        t = max(per_exit)
        print("### Guest boot\n")
        print(f"A Linux boot to /init under the runner's KVM takes {exits:.0f} VM exits "
              f"and {boot_s:.2f} s.\n")
        thunk_ms = exits * t / mhz / 1000
        print(f"- thunk, at the costliest exit path above: {thunk_ms:.3f} ms "
              f"({thunk_ms / 10 / boot_s:.4f}% of the boot)")
        if ibpb:
            ibpb_ms = exits * ibpb / mhz / 1000
            print(f"- ibpb: at least {ibpb_ms:.3f} ms ({ibpb_ms / 10 / boot_s:.4f}%), "
                  "plus refilling the flushed predictors")
        print()

    keys = sorted({k for (v, a, k) in hv if k.endswith("roundtrip_cycles") and a == "kvm"})
    if keys:
        print("### Nested round trips (dominated by the runner's nested KVM)\n")
        print("| metric | none | thunk | ibpb | count |\n|---|---|---|---|---|")
        for k in keys:
            def cell(v):
                xs = hv.get((v, "kvm", k))
                return f"{statistics.median(xs):.0f}" if xs else "-"
            print(f"| {k} | {cell('none')} | {cell('thunk')} | {cell('ibpb')} | {cell('count')} |")


if __name__ == "__main__":
    main()
