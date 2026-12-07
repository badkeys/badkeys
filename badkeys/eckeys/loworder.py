# See https://eprint.iacr.org/2020/1244 for details.
# The points were lifted from https://github.com/jedisct1/libsodium/blob/master/src/libsodium/crypto_scalarmult/curve25519/ref10/x25519_ref10.c


_P25519 = 2**255 - 19
_P448 = 2**448 - 2**224 - 1

# The two order-8 Edwards y coordinates are negatives of each other.
_ED25519_ORDER8_Y = int.from_bytes(bytes.fromhex(
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    byteorder="little")

_CURVES = {
    "x25519": (32, _P25519, {
        0, 1, _P25519 - 1,
        325606250916557431795983626356110631294008115727848805560023387167927233504,
        39382357235489614581723060781553021112529911719440698176882885853963445705823,
    }),
    "x448": (56, _P448, {0, 1, _P448 - 1}),
    "ed25519": (32, _P25519, {
        0, 1, _P25519 - 1, _P25519, _P25519 + 1,
        _ED25519_ORDER8_Y, _P25519 - _ED25519_ORDER8_Y,
    }),
    "ed448": (57, _P448, {0, 1, _P448 - 1, _P448, _P448 + 1}),
}


def loworder(pub, curve):
    if curve not in _CURVES:
        msg = f"Unsupported curve for low-order check: {curve}"
        raise ValueError(msg)
    size, prime, coordinates = _CURVES[curve]
    if len(pub) != size:
        msg = f"Invalid {curve} public key length: expected {size}, got {len(pub)}"
        raise ValueError(msg)
    coordinate = int.from_bytes(pub, byteorder="little")
    if curve in {"x25519", "ed25519", "ed448"}:
        # RFC 7748 masks X25519's top bit; RFC 8032 uses it as the x sign.
        coordinate &= (1 << (size * 8 - 1)) - 1
    if curve.startswith("x"):
        # RFC 7748 requires acceptance of non-canonical Montgomery coordinates.
        coordinate %= prime
    if coordinate in coordinates:
        return {"detected": True, "subtest": "low_order"}
    return False
