#!/usr/bin/env python3
"""Standalone zero-dependency verifier for VerifyHash CLEFIA S1 S-box Boolean circuits.

Verifies every JSON and SLP circuit in circuits/ exhaustively across all 256 inputs
against the official RFC 6114 / ISO/IEC 29192-2 CLEFIA S1 table (and verifies exact
GF(2^8) algebraic inversion equivalence), checks exact gate counts, depth, AND-depth,
zero dead gates, and runs must-fail mutation controls.
"""

import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Official RFC 6114 Section 2.2.3 CLEFIA S1 table
RFC6114_S1 = [
    0x6c, 0xda, 0xc3, 0xe9, 0x4e, 0x9d, 0x0a, 0x3d, 0xb8, 0x36, 0xb4, 0x38, 0x13, 0x34, 0x0c, 0xd9,
    0xbf, 0x74, 0x94, 0x8f, 0xb7, 0x9c, 0xe5, 0xdc, 0x9e, 0x07, 0x49, 0x4f, 0x98, 0x2c, 0xb0, 0x93,
    0x12, 0xeb, 0xcd, 0xb3, 0x92, 0xe7, 0x41, 0x60, 0xe3, 0x21, 0x27, 0x3b, 0xe6, 0x19, 0xd2, 0x0e,
    0x91, 0x11, 0xc7, 0x3f, 0x2a, 0x8e, 0xa1, 0xbc, 0x2b, 0xc8, 0xc5, 0x0f, 0x5b, 0xf3, 0x87, 0x8b,
    0xfb, 0xf5, 0xde, 0x20, 0xc6, 0xa7, 0x84, 0xce, 0xd8, 0x65, 0x51, 0xc9, 0xa4, 0xef, 0x43, 0x53,
    0x25, 0x5d, 0x9b, 0x31, 0xe8, 0x3e, 0x0d, 0xd7, 0x80, 0xff, 0x69, 0x8a, 0xba, 0x0b, 0x73, 0x5c,
    0x6e, 0x54, 0x15, 0x62, 0xf6, 0x35, 0x30, 0x52, 0xa3, 0x16, 0xd3, 0x28, 0x32, 0xfa, 0xaa, 0x5e,
    0xcf, 0xea, 0xed, 0x78, 0x33, 0x58, 0x09, 0x7b, 0x63, 0xc0, 0xc1, 0x46, 0x1e, 0xdf, 0xa9, 0x99,
    0x55, 0x04, 0xc4, 0x86, 0x39, 0x77, 0x82, 0xec, 0x40, 0x18, 0x90, 0x97, 0x59, 0xdd, 0x83, 0x1f,
    0x9a, 0x37, 0x06, 0x24, 0x64, 0x7c, 0xa5, 0x56, 0x48, 0x08, 0x85, 0xd0, 0x61, 0x26, 0xca, 0x6f,
    0x7e, 0x6a, 0xb6, 0x71, 0xa0, 0x70, 0x05, 0xd1, 0x45, 0x8c, 0x23, 0x1c, 0xf0, 0xee, 0x89, 0xad,
    0x7a, 0x4b, 0xc2, 0x2f, 0xdb, 0x5a, 0x4d, 0x76, 0x67, 0x17, 0x2d, 0xf4, 0xcb, 0xb1, 0x4a, 0xa8,
    0xb5, 0x22, 0x47, 0x3a, 0xd5, 0x10, 0x4c, 0x72, 0xcc, 0x00, 0xf9, 0xe0, 0xfd, 0xe2, 0xfe, 0xae,
    0xf8, 0x5f, 0xab, 0xf1, 0x1b, 0x42, 0x81, 0xd6, 0xbe, 0x44, 0x29, 0xa6, 0x57, 0xb9, 0xaf, 0xf2,
    0xd4, 0x75, 0x66, 0xbb, 0x68, 0x9f, 0x50, 0x02, 0x01, 0x3c, 0x7f, 0x8d, 0x1a, 0x88, 0xbd, 0xac,
    0xf7, 0xe4, 0x79, 0x96, 0xa2, 0xfc, 0x6d, 0xb2, 0x6b, 0x03, 0xe1, 0x2e, 0x7d, 0x14, 0x95, 0x1d,
]


def _gf_mul_11b(a: int, b: int) -> int:
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def _gf_inv_11b(a: int) -> int:
    if a == 0:
        return 0
    r, base, e = 1, a, 254
    while e > 0:
        if e & 1:
            r = _gf_mul_11b(r, base)
        base = _gf_mul_11b(base, base)
        e >>= 1
    return r


def _check_algebraic_s1():
    lin_cols = (0x01, 0x26, 0x68, 0xA6, 0x97, 0xEE, 0x75, 0xA4)
    lout_cols = (0xE3, 0x82, 0x8D, 0x81, 0x26, 0x45, 0xD9, 0x2D)
    for x in range(256):
        u = 0x62
        for j in range(8):
            if (x >> j) & 1:
                u ^= lin_cols[j]
        iv = _gf_inv_11b(u)
        y = 0x69
        for j in range(8):
            if (iv >> j) & 1:
                y ^= lout_cols[j]
        assert y == RFC6114_S1[x], f"Algebraic S1 check failed at {x}"


_check_algebraic_s1()


def eval_circuit(gates, outputs):
    n = len(gates)
    vals = [0] * (8 + n)
    dep = [0] * (8 + n)
    ad = [0] * (8 + n)
    for i in range(8):
        bit = 7 - i
        v = 0
        for x in range(256):
            if (x >> bit) & 1:
                v |= 1 << x
        vals[i] = v
    mask256 = (1 << 256) - 1
    counts = {"AND": 0, "XOR": 0, "XNOR": 0}
    for idx, (op, a, b) in enumerate(gates):
        if not (0 <= a < 8 + idx and 0 <= b < 8 + idx):
            raise ValueError(f"Non-topological gate {idx}: {(op, a, b)}")
        dep[8 + idx] = max(dep[a], dep[b]) + 1
        ad[8 + idx] = max(ad[a], ad[b]) + (1 if op == "AND" else 0)
        if op == "AND":
            vals[8 + idx] = vals[a] & vals[b]
        elif op == "XOR":
            vals[8 + idx] = vals[a] ^ vals[b]
        elif op == "XNOR":
            vals[8 + idx] = (vals[a] ^ vals[b]) ^ mask256
        else:
            raise ValueError(f"Disallowed gate op: {op}")
        counts[op] += 1

    used = [False] * (8 + n)
    stack = list(outputs)
    while stack:
        w = stack.pop()
        if w < 8 or used[w]:
            continue
        used[w] = True
        _, a, b = gates[w - 8]
        stack.extend([a, b])
    dead = sum(1 for i in range(n) if not used[8 + i])

    mismatches = 0
    for x in range(256):
        y = 0
        for o in range(8):
            if (vals[outputs[o]] >> x) & 1:
                y |= 1 << (7 - o)
        if y != RFC6114_S1[x]:
            mismatches += 1
    gd = max(dep[o] for o in outputs)
    adep = max(ad[o] for o in outputs)
    return mismatches, counts, gd, adep, dead


def parse_slp(path):
    idx_map = {f"x{i}": i for i in range(8)}
    gates = []
    outs = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            lhs, rhs = [p.strip() for p in s.split("=")]
            if rhs.startswith("~(") and rhs.endswith(")"):
                a, b = [p.strip() for p in rhs[2:-1].split("^")]
                op = "XNOR"
            elif "&" in rhs:
                a, b = [p.strip() for p in rhs.split("&")]
                op = "AND"
            elif "^" in rhs:
                a, b = [p.strip() for p in rhs.split("^")]
                op = "XOR"
            else:
                outs[lhs] = idx_map[rhs]
                continue
            idx_map[lhs] = 8 + len(gates)
            gates.append([op, idx_map[a], idx_map[b]])
    outputs = [outs[f"y{o}"] for o in range(8)]
    return gates, outputs


def main():
    json_files = sorted(glob.glob(os.path.join(HERE, "circuits", "*.json")))
    if not json_files:
        print("FAIL: no circuit JSON files found", file=sys.stderr)
        return 1

    for jf in json_files:
        base = os.path.splitext(os.path.basename(jf))[0]
        sf = os.path.join(HERE, "circuits", base + ".slp")
        with open(jf, "r", encoding="utf-8") as f:
            data = json.load(f)
        mm, cnt, gd, adep, dead = eval_circuit(data["gates"], data["outputs"])
        assert mm == 0 and dead == 0, f"{base}.json failed: mm={mm}, dead={dead}"
        c = data["counts"]
        assert (
            c["AND"] == cnt["AND"]
            and c["XOR"] == cnt["XOR"]
            and c["XNOR"] == cnt["XNOR"]
            and c["NOT"] == 0
            and c["total"] == len(data["gates"])
            and c["depth"] == gd
            and c["and_depth"] == adep
        ), f"{base}.json metadata mismatch"

        slp_gates, slp_outs = parse_slp(sf)
        mm2, cnt2, gd2, adep2, dead2 = eval_circuit(slp_gates, slp_outs)
        assert mm2 == 0 and dead2 == 0, f"{base}.slp failed: mm={mm2}, dead={dead2}"
        assert (cnt2, gd2, adep2) == (cnt, gd, adep), f"{base}.slp != json"

        mut = [list(g) for g in data["gates"]]
        mut[0][0] = "XNOR" if mut[0][0] == "XOR" else "XOR"
        mm_mut, *_ = eval_circuit(mut, data["outputs"])
        assert mm_mut > 0, f"{base} mutation control failed!"

        print(
            f"[PASS] {base}: {len(data['gates'])}g "
            f"({cnt['AND']}A+{cnt['XOR']}X+{cnt['XNOR']}XN, 0 NOT) "
            f"d={gd} AD={adep} 256/256 OK (JSON+SLP+mutation)"
        )
    print(f"ALL {len(json_files)} CLEFIA S1 CIRCUITS VERIFIED 256/256.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
