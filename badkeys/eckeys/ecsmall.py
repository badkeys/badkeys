# SPDX-License-Identifier: MIT
#
# Part of badkeys: https://badkeys.info/
#
# Detect EC keys with a small private key d (or small n - d), e.g., the
# eMudhra intermediate CA keys revoked in 2026 had d < 256.
#
# Uses baby-step giant-step. The table is keyed on the x coordinate,
# so every entry covers both j and -j. Only the x coordinate of the
# public key is needed, y is recovered via point decompression.

import functools

import gmpy2

# Search d < ~2^SEARCHBITS and n - d < ~2^SEARCHBITS
# Cost grows with 2^(SEARCHBITS/2), 8 takes ~0.2 ms per key
SEARCHBITS = 8

# Short Weierstrass curves y^2 = x^3 + ax + b, all with p % 4 == 3
CURVES = {
    "p256": {
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "a": -3,
        "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        "n": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        "gx": 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        "gy": 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    },
    "p384": {
        "p": int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
                 "FFFFFFFF0000000000000000FFFFFFFF", 16),
        "a": -3,
        "b": int("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
                 "C656398D8A2ED19D2A85C8EDD3EC2AEF", 16),
        "n": int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
                 "581A0DB248B0A77AECEC196ACCC52973", 16),
        "gx": int("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
                  "5502F25DBF55296C3A545E3872760AB7", 16),
        "gy": int("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0"
                  "0A60B1CE1D7E819D7A431D7C90EA0E5F", 16),
    },
    "p521": {
        "p": (1 << 521) - 1,
        "a": -3,
        "b": int("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF1"
                 "09E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B50"
                 "3F00", 16),
        "n": int("01FF" + "FFFFFFFF" * 7 + "FFFFFFFA"
                 "51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16),
        "gx": int("00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D"
                  "3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5"
                  "BD66", 16),
        "gy": int("011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E"
                  "662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD1"
                  "6650", 16),
    },
    "secp256k1": {
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        "a": 0,
        "b": 7,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        "gx": 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        "gy": 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    },
}


def _add(pt1, pt2, p, a):
    # Affine point addition, None is the point at infinity
    if pt1 is None:
        return pt2
    if pt2 is None:
        return pt1
    x1, y1 = pt1
    x2, y2 = pt2
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + a) * gmpy2.invert(2 * y1, p) % p
    else:
        lam = (y2 - y1) * gmpy2.invert(x2 - x1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return x3, (lam * (x1 - x3) - y1) % p


def _mul(k, pt, p, a):
    R = None
    while k:
        if k & 1:
            R = _add(R, pt, p, a)
        pt = _add(pt, pt, p, a)
        k >>= 1
    return R


def _params(curve):
    c = CURVES[curve]
    return gmpy2.mpz(c["p"]), gmpy2.mpz(c["a"]), c["n"], (gmpy2.mpz(c["gx"]), gmpy2.mpz(c["gy"]))


@functools.cache
def _babysteps(curve, m):
    # Maps x(jG) -> j for j in 1..m
    p, a, _, G = _params(curve)
    table = {}
    P = None
    for j in range(1, m + 1):
        P = _add(P, G, p, a)
        table.setdefault(P[0], j)
    return table


def _decompress(x, curve):
    p = CURVES[curve]["p"]
    rhs = (x * x * x + CURVES[curve]["a"] * x + CURVES[curve]["b"]) % p
    y = gmpy2.powmod(rhs, (p + 1) // 4, p)
    if y * y % p != rhs:
        return None
    return y


def _result(d, n, signknown):
    if not signknown:
        # Without y, the key could be d or n - d, report the smaller one
        d = min(d, n - d)
    if d > n // 2:
        return {"d": d, "debug": f"private key d = n - {n - d:#x}"}
    return {"d": d, "debug": f"private key d = {d:#x}"}


def ecsmall(x, curve="", y=None, bits=SEARCHBITS):
    if curve not in CURVES or not 0 < x < CURVES[curve]["p"]:
        return False
    signknown = y is not None
    if not signknown:
        y = _decompress(x, curve)
        if y is None:
            return False
    p, a, n, G = _params(curve)
    Q = (gmpy2.mpz(x), gmpy2.mpz(y))
    if (Q[1] * Q[1] - Q[0] ** 3 - a * Q[0] - CURVES[curve]["b"]) % p:
        # Not on the curve
        return False
    m = 1 << ((bits + 1) // 2)
    table = _babysteps(curve, m)
    step = _mul(m, G, p, a)
    negstep = (step[0], -step[1] % p)
    # Walk from Q to find small d, from -Q to find small n - d
    for start, sign in ((Q, 1), ((Q[0], -Q[1] % p), -1)):
        R = start
        for i in range(m + 1):
            if R is None:
                return _result(sign * i * m % n, n, signknown)
            j = table.get(R[0])
            if j is not None:
                for e in (i * m + j, i * m - j):
                    d = sign * e % n
                    if _mul(d, G, p, a) == Q:
                        return _result(d, n, signknown)
            R = _add(R, negstep, p, a)
    return False
