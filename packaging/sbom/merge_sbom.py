#!/usr/bin/env python3
# ===========================================================================
# Merge per-crate CycloneDX SBOMs (cargo-cyclonedx) and the hand-written
# vendored C components into one release SBOM.
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Standard library only. Called by packaging/sbom/build-sbom.sh.
# ===========================================================================
"""Merge cargo-cyclonedx output and vendored C components into one SBOM."""

import argparse
import datetime
import json
import os
import re
import sys
import uuid

SPEC_VERSION = "1.5"


def die(msg):
    print(f"::error::merge_sbom: {msg}", file=sys.stderr)
    sys.exit(1)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def prop(component, name):
    for p in component.get("properties", []):
        if p.get("name") == name:
            return p.get("value")
    return None


def check_vendored(vendored, vendor_md, repo_root):
    """Fail if the hand-written components drift from VENDOR.md or the tree."""
    with open(vendor_md, encoding="utf-8") as f:
        text = f.read()
    # | `mlkem-native/` | <https://github.com/...> | v2.1.0 | `<40-hex commit>` |
    rows = re.findall(
        r"^\|\s*`([^`/]+)/`\s*\|\s*<([^>]+)>\s*\|[^|]*\|\s*`([0-9a-f]{40})`\s*\|",
        text,
        re.M,
    )
    pinned = {name: (url, commit) for name, url, commit in rows}
    if not pinned:
        die(f"no pinned libraries found in {vendor_md}")
    names = {c["name"] for c in vendored}
    if names != set(pinned):
        die(f"vendored components {sorted(names)} != {vendor_md} {sorted(pinned)}")
    for c in vendored:
        url, commit = pinned[c["name"]]
        if prop(c, "quantavirt:upstream-commit") != commit or not c.get("purl", "").endswith("@" + commit):
            die(f"{c['name']}: commit in vendored-c.cdx.json does not match {vendor_md} ({commit})")
        vcs = [r["url"] for r in c.get("externalReferences", []) if r.get("type") == "vcs"]
        if vcs != [url]:
            die(f"{c['name']}: vcs URL {vcs} does not match {vendor_md} ({url})")
        path = prop(c, "quantavirt:vendored-path")
        if not path or not os.path.isdir(os.path.join(repo_root, path)):
            die(f"{c['name']}: vendored path {path!r} does not exist")


def walk(components):
    for c in components:
        yield c
        yield from walk(c.get("components", []))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version", required=True, help="QuantaVirt version (VERSION file)")
    ap.add_argument("--vendored", required=True, help="vendored-c.cdx.json")
    ap.add_argument("--vendor-md", required=True, help="third_party/pqca/VENDOR.md")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--exclude", action="append", default=[], help="crate name to leave out (repeatable)")
    ap.add_argument("--tool-version", default="unknown", help="cargo-cyclonedx version")
    ap.add_argument("--output", required=True)
    ap.add_argument("boms", nargs="+", help="per-crate SBOMs from cargo-cyclonedx")
    args = ap.parse_args()

    vendored = load(args.vendored)["components"]
    check_vendored(vendored, args.vendor_md, args.repo_root)

    crate_boms = []
    for path in sorted(args.boms):
        bom = load(path)
        if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != SPEC_VERSION:
            die(f"{path}: not a CycloneDX {SPEC_VERSION} BOM")
        root = bom["metadata"]["component"]
        if root["name"] in args.exclude:
            continue
        crate_boms.append(bom)
    if not crate_boms:
        die("no crate SBOMs to merge")

    # Workspace crates first, with their Cargo-target subcomponents; then every
    # dependency once (a workspace crate that is also a dependency of another
    # crate keeps its root entry).
    components = {}
    roots = []
    for bom in crate_boms:
        root = bom["metadata"]["component"]
        roots.append(root["bom-ref"])
        components[root["bom-ref"]] = root
    for bom in crate_boms:
        for c in bom.get("components", []):
            components.setdefault(c["bom-ref"], c)
    for c in vendored:
        if c["bom-ref"] in components:
            die(f"duplicate bom-ref {c['bom-ref']}")
        components[c["bom-ref"]] = c

    deps = {}
    for bom in crate_boms:
        for d in bom.get("dependencies", []):
            deps.setdefault(d["ref"], set()).update(d.get("dependsOn", []))

    top_ref = f"quantavirt@{args.version}"
    deps[top_ref] = set(roots) | {c["bom-ref"] for c in vendored}
    for c in vendored:
        deps.setdefault(c["bom-ref"], set())

    # Every bom-ref must be unique, and every dependency must point at one.
    all_refs = [top_ref] + [c["bom-ref"] for c in walk(components.values()) if "bom-ref" in c]
    dupes = sorted({r for r in all_refs if all_refs.count(r) > 1}) if len(all_refs) != len(set(all_refs)) else []
    if dupes:
        die(f"duplicate bom-refs: {dupes[:5]}")
    known = set(all_refs)
    dangling = sorted({r for ref, ons in deps.items() for r in ons | {ref} if r not in known})
    if dangling:
        print(f"::warning::merge_sbom: dropping {len(dangling)} dangling dependency refs, e.g. {dangling[:3]}", file=sys.stderr)
    dependencies = [
        {"ref": ref, "dependsOn": sorted(r for r in ons if r in known)}
        for ref, ons in sorted(deps.items())
        if ref in known
    ]

    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = (
        datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
        if epoch
        else datetime.datetime.now(datetime.timezone.utc)
    )
    properties = [{"name": "quantavirt:sbom-scope", "value": (
        "Rust workspace crates shipped in the release (all target platforms) and their "
        "crates.io dependencies, plus C libraries vendored in third_party/pqca. "
        "First-party C code (hypervisor, kernel, devices) is part of the top-level component."
    )}]
    if os.environ.get("GITHUB_SHA"):
        properties.append({"name": "quantavirt:git-commit", "value": os.environ["GITHUB_SHA"]})

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {"type": "application", "name": "cargo-cyclonedx", "version": args.tool_version},
                    {"type": "application", "name": "packaging/sbom/merge_sbom.py"},
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": top_ref,
                "supplier": {"name": "Dyber, Inc.", "url": ["https://dyber.org"]},
                "name": "quantavirt",
                "version": args.version,
                "description": "QuantaVirt post-quantum hypervisor and management tools",
                "licenses": [{"expression": "Apache-2.0 OR GPL-2.0-only"}],
                "purl": f"pkg:github/dyber-pqc/quantavirt@v{args.version}",
                "externalReferences": [{"type": "vcs", "url": "https://github.com/dyber-pqc/QuantaVirt"}],
            },
            "properties": properties,
        },
        "components": list(components.values()),
        "dependencies": dependencies,
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2, sort_keys=False)
        f.write("\n")
    n_crates = sum(1 for c in components.values() if not c["bom-ref"].startswith("vendored:"))
    print(f"wrote {args.output}: {len(roots)} workspace crates, {n_crates} Rust components, "
          f"{len(vendored)} vendored C libraries, {len(dependencies)} dependency entries")


if __name__ == "__main__":
    main()
