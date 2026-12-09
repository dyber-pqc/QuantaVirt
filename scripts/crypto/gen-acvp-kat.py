#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
"""Generate tests/compliance/acvp/acvp_vectors.h from NIST ACVP-Server JSON.

The vectors are a deterministic subset of NIST's own FIPS 203/204/205
test vectors (usnistgov/ACVP-Server, gen-val/json-files/*/internalProjection
.json) at a pinned commit. Large expected outputs (keys, ciphertexts,
signatures) are stored as their SHA3-256, inputs in full.

    scripts/crypto/gen-acvp-kat.py --fetch            # download, then generate
    scripts/crypto/gen-acvp-kat.py --acvp-dir DIR     # use downloaded files

Pre-hash (HashML-DSA / HashSLH-DSA) and external-mu groups are skipped:
QuantaVirt's API does not expose those interfaces.
"""
import argparse
import hashlib
import json
import os
import sys
import urllib.request

ACVP_COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"  # tag v1.1.0.43
ACVP_URL = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
            f"{ACVP_COMMIT}/gen-val/json-files/{{}}/internalProjection.json")
FILES = [
    "ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203",
    "ML-DSA-keyGen-FIPS204", "ML-DSA-sigGen-FIPS204", "ML-DSA-sigVer-FIPS204",
    "SLH-DSA-keyGen-FIPS205", "SLH-DSA-sigGen-FIPS205",
    "SLH-DSA-sigVer-FIPS205",
]

MLKEM = {"ML-KEM-512": 0, "ML-KEM-768": 1, "ML-KEM-1024": 2}
MLDSA = {"ML-DSA-44": 0, "ML-DSA-65": 1, "ML-DSA-87": 2}
SLH = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s",
       "SHA2-256f", "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f",
       "SHAKE-256s", "SHAKE-256f"]
SLHDSA = {f"SLH-DSA-{n}": i for i, n in enumerate(SLH)}
# sigVer: signatures are up to 49 KB, so only these parameter sets
SLH_SIGVER_SETS = {"SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-192f"}


def h(x):
    return hashlib.sha3_256(bytes.fromhex(x)).hexdigest()


def load(d, name):
    with open(os.path.join(d, name + ".json"), encoding="utf-8") as f:
        return json.load(f)["testGroups"]


def pick(tests, n, key=None):
    """The n tests with the shortest `key` field (ties: lowest tcId)."""
    if key:
        tests = sorted(tests, key=lambda t: (len(t.get(key, "")), t["tcId"]))
    return tests[:n]


def pick_both(tests, n, key):
    """Up to n passing and n failing verification cases."""
    ok = pick([t for t in tests if t["testPassed"]], n, key)
    bad = pick([t for t in tests if not t["testPassed"]], n, key)
    return ok + bad


def c(s):
    return '"' + s + '"'


def emit(out, ctype, name, rows):
    out.append(f"static const {ctype} {name}[] = {{")
    for r in rows:
        out.append("    { " + ", ".join(str(x) for x in r) + " },")
    out.append("};")
    out.append("")


def generate(d):
    out = []
    # ---------------- ML-KEM
    rows = []
    for g in load(d, "ML-KEM-keyGen-FIPS203"):
        for t in g["tests"]:
            rows.append((t["tcId"], MLKEM[g["parameterSet"]], c(t["d"] + t["z"]),
                         c(h(t["ek"])), c(h(t["dk"]))))
    emit(out, "acvp_mlkem_keygen_t", "acvp_mlkem_keygen", rows)

    enc, dec = [], []
    for g in load(d, "ML-KEM-encapDecap-FIPS203"):
        v = MLKEM[g["parameterSet"]]
        if g["function"] == "encapsulation":
            for t in pick(g["tests"], 5):
                enc.append((t["tcId"], v, c(t["ek"]), c(t["m"]), c(h(t["c"])),
                            c(t["k"])))
        elif g["function"] == "decapsulation":
            for t in pick(g["tests"], 5):
                dec.append((t["tcId"], v, c(t["dk"]), c(t["c"]), c(t["k"])))
    emit(out, "acvp_mlkem_encap_t", "acvp_mlkem_encap", enc)
    emit(out, "acvp_mlkem_decap_t", "acvp_mlkem_decap", dec)

    # ---------------- ML-DSA
    rows = []
    for g in load(d, "ML-DSA-keyGen-FIPS204"):
        for t in pick(g["tests"], 5):
            rows.append((t["tcId"], MLDSA[g["parameterSet"]], c(t["seed"]),
                         c(h(t["pk"])), c(h(t["sk"]))))
    emit(out, "acvp_mldsa_keygen_t", "acvp_mldsa_keygen", rows)

    rows = []
    for g in load(d, "ML-DSA-sigGen-FIPS204"):
        if g.get("externalMu") or g["preHash"] == "preHash":
            continue
        if g.get("cornerCase", "none") != "none":
            continue
        internal = 1 if g["signatureInterface"] == "internal" else 0
        for t in pick(g["tests"], 2, "message"):
            rnd = t.get("rnd", "00" * 32)
            rows.append((t["tcId"], MLDSA[g["parameterSet"]], internal,
                         c(t["sk"]), c(t["message"]), c(t.get("context", "")),
                         c(rnd), c(h(t["signature"]))))
    emit(out, "acvp_mldsa_siggen_t", "acvp_mldsa_siggen", rows)

    rows = []
    for g in load(d, "ML-DSA-sigVer-FIPS204"):
        if g.get("externalMu") or g["preHash"] == "preHash":
            continue
        internal = 1 if g["signatureInterface"] == "internal" else 0
        for t in pick_both(g["tests"], 1, "message"):
            rows.append((t["tcId"], MLDSA[g["parameterSet"]], internal,
                         c(t["pk"]), c(t["message"]), c(t.get("context", "")),
                         c(t["signature"]), 1 if t["testPassed"] else 0))
    emit(out, "acvp_mldsa_sigver_t", "acvp_mldsa_sigver", rows)

    # ---------------- SLH-DSA
    rows = []
    for g in load(d, "SLH-DSA-keyGen-FIPS205"):
        for t in pick(g["tests"], 2):
            rows.append((t["tcId"], SLHDSA[g["parameterSet"]],
                         c(t["skSeed"] + t["skPrf"] + t["pkSeed"]), c(t["pk"]),
                         c(t["sk"])))
    emit(out, "acvp_slhdsa_keygen_t", "acvp_slhdsa_keygen", rows)

    rows = []
    seen = set()
    for g in load(d, "SLH-DSA-sigGen-FIPS205"):
        if g["preHash"] == "preHash":
            continue
        internal = 1 if g["signatureInterface"] == "internal" else 0
        # one case per (parameter set, interface, deterministic)
        k = (g["parameterSet"], internal, g["deterministic"])
        if k in seen:
            continue
        seen.add(k)
        for t in pick(g["tests"], 1, "message"):
            rows.append((t["tcId"], SLHDSA[g["parameterSet"]], internal,
                         c(t["sk"]), c(t["message"]), c(t.get("context", "")),
                         c(t.get("additionalRandomness", "")),
                         c(h(t["signature"]))))
    emit(out, "acvp_slhdsa_siggen_t", "acvp_slhdsa_siggen", rows)

    rows = []
    for g in load(d, "SLH-DSA-sigVer-FIPS205"):
        if g["preHash"] == "preHash" or g["parameterSet"] not in SLH_SIGVER_SETS:
            continue
        internal = 1 if g["signatureInterface"] == "internal" else 0
        for t in pick_both(g["tests"], 1, "message"):
            rows.append((t["tcId"], SLHDSA[g["parameterSet"]], internal,
                         c(t["pk"]), c(t["message"]), c(t.get("context", "")),
                         c(t["signature"]), 1 if t["testPassed"] else 0))
    emit(out, "acvp_slhdsa_sigver_t", "acvp_slhdsa_sigver", rows)
    return out


HEADER = f"""/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * GENERATED by scripts/crypto/gen-acvp-kat.py -- do not edit.
 *
 * A subset of NIST's ACVP test vectors for FIPS 203 (ML-KEM), FIPS 204
 * (ML-DSA) and FIPS 205 (SLH-DSA), from usnistgov/ACVP-Server at commit
 * {ACVP_COMMIT} (v1.1.0.43), gen-val/json-files.
 * Hex strings; expected keys, ciphertexts and signatures as SHA3-256 hashes.
 */
#ifndef QV_ACVP_VECTORS_H
#define QV_ACVP_VECTORS_H

typedef struct {{ int tc, v; const char *seed, *ek_h, *dk_h; }} acvp_mlkem_keygen_t;
typedef struct {{ int tc, v; const char *ek, *m, *c_h, *k; }} acvp_mlkem_encap_t;
typedef struct {{ int tc, v; const char *dk, *c, *k; }} acvp_mlkem_decap_t;
typedef struct {{ int tc, v; const char *seed, *pk_h, *sk_h; }} acvp_mldsa_keygen_t;
typedef struct {{ int tc, v, internal; const char *sk, *msg, *ctx, *rnd, *sig_h; }} acvp_mldsa_siggen_t;
typedef struct {{ int tc, v, internal; const char *pk, *msg, *ctx, *sig; int pass; }} acvp_mldsa_sigver_t;
typedef struct {{ int tc, v; const char *seed, *pk, *sk; }} acvp_slhdsa_keygen_t;
typedef struct {{ int tc, v, internal; const char *sk, *msg, *ctx, *addrnd, *sig_h; }} acvp_slhdsa_siggen_t;
typedef struct {{ int tc, v, internal; const char *pk, *msg, *ctx, *sig; int pass; }} acvp_slhdsa_sigver_t;

"""


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--acvp-dir", help="directory with <name>.json files")
    ap.add_argument("--fetch", action="store_true",
                    help="download the pinned files into --acvp-dir "
                         "(default: ./acvp-vectors)")
    ap.add_argument("--output", default=os.path.join(
        os.path.dirname(__file__), "..", "..", "tests", "compliance", "acvp",
        "acvp_vectors.h"))
    a = ap.parse_args()
    d = a.acvp_dir or "acvp-vectors"
    if a.fetch:
        os.makedirs(d, exist_ok=True)
        for f in FILES:
            print("fetching", f, file=sys.stderr)
            urllib.request.urlretrieve(ACVP_URL.format(f),
                                       os.path.join(d, f + ".json"))
    body = generate(d)
    os.makedirs(os.path.dirname(os.path.abspath(a.output)), exist_ok=True)
    with open(a.output, "w", encoding="utf-8", newline="\n") as f:
        f.write(HEADER + "\n".join(body) + "\n#endif /* QV_ACVP_VECTORS_H */\n")
    print(f"wrote {a.output} ({os.path.getsize(a.output)} bytes)",
          file=sys.stderr)


if __name__ == "__main__":
    main()
