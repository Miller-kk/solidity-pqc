#!/usr/bin/env python3
"""Generates src/experimental/BonsaiVerifier.sol.

The BLAKE2s compression is unrolled: ten rounds, each with its sixteen message
words placed into four-lane vectors by constant shifts, following the sigma
permutation of RFC 7693. Writing that by hand invites a wrong shift; this script
derives every constant instead. Run: python3 tools/gen_bonsai.py
"""
import os

SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]
IV_S = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
IV_B = [0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
        0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179]
M32 = 0xFFFFFFFF
lanes = lambda w: sum(x << (64 * i) for i, x in enumerate(w))
M = lanes([M32] * 4)
H = lambda x, n=64: "0x" + format(x, "0%dx" % n)


def element(word, lane):
    """message word `word` (bits 32w.. of the little-endian block halves) into `lane`"""
    src = "r0" if word < 8 else "r1"
    have, want = 32 * (word % 8), 64 * lane
    mask = H(M32 << want)
    if want > have:
        return f"and(shl({want - have}, {src}), {mask})"
    if want < have:
        return f"and(shr({have - want}, {src}), {mask})"
    return f"and({src}, {mask})"


def vector(words):
    e = [element(w, j) for j, w in enumerate(words)]
    return f"or(or({e[0]}, {e[1]}), or({e[2]}, {e[3]}))"


def g(x, y, ind):
    m = H(M)
    return "\n".join(ind + line for line in [
        f"a := add(add(a, b), {x})",
        f"d := and(xor(d, a), {m})",
        f"d := and(or(shr(16, d), shl(16, d)), {m})",
        "c := add(c, d)",
        f"b := and(xor(b, c), {m})",
        f"b := and(or(shr(12, b), shl(20, b)), {m})",
        f"a := add(add(a, b), {y})",
        f"d := and(xor(d, a), {m})",
        f"d := and(or(shr(8, d), shl(24, d)), {m})",
        "c := add(c, d)",
        f"b := and(xor(b, c), {m})",
        f"b := and(or(shr(7, b), shl(25, b)), {m})",
    ])


def rounds(ind):
    out = []
    for r, s in enumerate(SIGMA):
        out.append(f"{ind}// round {r}")
        out.append(g(vector([s[0], s[2], s[4], s[6]]), vector([s[1], s[3], s[5], s[7]]), ind))
        out += [ind + "b := or(shr(64, b), shl(192, b))", ind + "c := or(shr(128, c), shl(128, c))",
                ind + "d := or(shr(192, d), shl(64, d))"]
        out.append(g(vector([s[8], s[10], s[12], s[14]]), vector([s[9], s[11], s[13], s[15]]), ind))
        out += [ind + "b := or(shl(64, b), shr(192, b))", ind + "c := or(shr(128, c), shl(128, c))",
                ind + "d := or(shl(192, d), shr(64, d))"]
    return "\n".join(out)


def b2b_init(person=b""):
    """the 64 initial state bytes of BLAKE2b-512, no key: little-endian IV xor the parameter block"""
    iv = b"".join(x.to_bytes(8, "little") for x in IV_B)
    p = bytearray(64)
    p[0], p[2], p[3] = 64, 1, 1
    p[48:48 + len(person)] = person
    h = bytes(a ^ b for a, b in zip(iv, p))
    return int.from_bytes(h[:32], "big"), int.from_bytes(h[32:], "big")


WOT = b"ZPQWOTv1"
subs = {
    "M": H(M),
    "IV_A": H(lanes(IV_S[:4])),
    "IV_B": H(lanes(IV_S[4:])),
    "H_A": H(lanes(IV_S[:4]) ^ 0x01010020),
    # the digit hash is personalized: bytes 24..31 of the parameter block xor h6, h7
    "H_B_WOT": H(lanes(IV_S[4:]) ^ (int.from_bytes(WOT[:4], "little") << 128) ^ (int.from_bytes(WOT[4:], "little") << 192)),
    "D_SEED": H(lanes(IV_S[4:]) ^ 64),
    "D_F": H(lanes(IV_S[4:]) ^ 106 ^ (M32 << 128)),
    "D_H": H(lanes(IV_S[4:]) ^ 126 ^ (M32 << 128)),
    "D_G2": H(lanes(IV_S[4:]) ^ 66 ^ (M32 << 128)),
    "ROUNDS": rounds(" " * 16),
    "B2B_0": H(b2b_init()[0]), "B2B_1": H(b2b_init()[1]),
    "MSG_1": H(b2b_init(b"ZPQMSGv1")[1]), "DGS_1": H(b2b_init(b"ZPQDGSv1")[1]),
    "REV": """y := or(shr(8, and(x, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00)), shl(8, and(x, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)))
                y := or(shr(16, and(y, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000)), shl(16, and(y, 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff)))
                y := or(shr(32, and(y, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000)), shl(32, and(y, 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff)))
                y := or(shr(64, and(y, 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000)), shl(64, and(y, 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff)))
                y := or(shr(128, y), shl(128, y))""",
    "M160": H((1 << 160) - 1),
}
here = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(here, "BonsaiVerifier.sol.in")).read()
for k, v in subs.items():
    src = src.replace("{{" + k + "}}", v)
assert "{{" not in src, src[src.index("{{"):][:40]
open(os.path.join(here, "..", "src", "experimental", "BonsaiVerifier.sol"), "w").write(src)
print("wrote src/experimental/BonsaiVerifier.sol,", len(src), "bytes")
