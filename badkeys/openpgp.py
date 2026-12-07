"""Parse GnuPG-exported OpenPGP public keys.

Packet framing, MPIs, and armor follow RFC 9580
https://www.rfc-editor.org/rfc/rfc9580.html
The v3/v4 key layouts and algorithm IDs follow RFC 4880
https://www.rfc-editor.org/rfc/rfc4880.html
GnuPG exports binary data by default and supports ASCII armor with --armor:
https://www.gnupg.org/documentation/manuals/gnupg/GPG-Input-and-Output.html
"""

import base64
import binascii
from io import BytesIO

from .checks import checkall, checkdsa, checkrsa, defaultchecks

_ARMOR_BEGIN = b"-----BEGIN PGP PUBLIC KEY BLOCK-----"
_ARMOR_END = "-----END PGP PUBLIC KEY BLOCK-----"
_PRIVATE_ARMOR_BEGIN = b"-----BEGIN PGP PRIVATE KEY BLOCK-----"
_PRIVATE_ARMOR_END = b"-----END PGP PRIVATE KEY BLOCK-----"
_KEYBOX_HEADER = b"KBXf"

# Public-key packet algorithm IDs from RFC 4880
_ALGO_ELGAMAL_ENCRYPT_ONLY = 16
_ALGO_DSA = 17
_ALGO_ECDH = 18
_ALGO_ECDSA = 19
_ALGO_ELGAMAL_ENCRYPT_OR_SIGN = 20
_ALGO_EDDSA = 22
_ALGO_RSA_ENCRYPT_OR_SIGN = 1
_ALGO_RSA_ENCRYPT_ONLY = 2
_ALGO_RSA_SIGN_ONLY = 3

# Key packet tags from RFC 9580
_TAG_SECRET_KEY = 5
_TAG_PUBLIC_KEY = 6
_TAG_SECRET_SUBKEY = 7
_TAG_PUBLIC_SUBKEY = 14

_CURVES = {
    bytes.fromhex("2a8648ce3d030107"): ("p256", 32),
    bytes.fromhex("2b81040022"): ("p384", 48),
    bytes.fromhex("2b81040023"): ("p521", 66),
    bytes.fromhex("2b8104000a"): ("secp256k1", 32),
}
_ED25519_OID = bytes.fromhex("2b06010401da470f01")
_CURVE25519_OID = bytes.fromhex("2b060104019755010501")


def _read(stream, length, what="OpenPGP packet"):
    data = stream.read(length)
    if len(data) != length:
        raise ValueError(f"Truncated {what}")
    return data


def _uint(stream, length):
    return int.from_bytes(_read(stream, length), "big")


def _packet_length(stream):
    first = _uint(stream, 1)
    if first < 192:
        return first, False
    if first < 224:
        return ((first - 192) << 8) + _uint(stream, 1) + 192, False
    if first == 255:
        return _uint(stream, 4), False
    return 1 << (first & 0x1F), True


def _packets(data):
    stream = BytesIO(data)
    while stream.tell() < len(data):
        header = _uint(stream, 1)
        if not header & 0x80:
            raise ValueError("Invalid OpenPGP packet header")

        if header & 0x40:
            tag = header & 0x3F
            length, partial = _packet_length(stream)
            body = bytearray()
            while True:
                body.extend(_read(stream, length))
                if not partial:
                    break
                length, partial = _packet_length(stream)
            body = bytes(body)
        else:
            tag = (header >> 2) & 0x0F
            length_type = header & 3
            if length_type == 3:
                body = stream.read()
            else:
                body = _read(stream, (1, 2, 4)[length_type])
                length = int.from_bytes(body, "big")
                body = _read(stream, length)
        yield tag, body


def _mpi(stream):
    bit_length = _uint(stream, 2)
    raw = _read(stream, (bit_length + 7) // 8, "OpenPGP MPI")
    value = int.from_bytes(raw, "big")
    if value.bit_length() != bit_length:
        raise ValueError("Invalid OpenPGP MPI")
    return value, raw


def _ec_result(curve, x, checks, y=None):
    result = {"type": "ec", "curve": curve, "x": x}
    if y is not None:
        result["y"] = y
    result["results"] = checkall(x, checks=checks)
    return result


def _check_curve(stream, algorithm, checks):
    oid = _read(stream, _uint(stream, 1), "OpenPGP curve OID")
    if algorithm == _ALGO_ECDH:
        _read(stream, _uint(stream, 1), "OpenPGP ECDH parameters")
    _point, point = _mpi(stream)
    if stream.read(1):
        raise ValueError("Unexpected data in OpenPGP elliptic-curve key")

    curve_info = _CURVES.get(oid)
    if algorithm == _ALGO_ECDSA and curve_info is None:
        return {"type": "unsupported", "results": {}}
    if algorithm in {_ALGO_ECDSA, _ALGO_ECDH} and curve_info is not None:
        curve, size = curve_info
        if len(point) != 1 + size * 2 or point[0] != 4:
            raise ValueError("Invalid OpenPGP elliptic-curve point")
        x = int.from_bytes(point[1:1 + size], "big")
        y = int.from_bytes(point[1 + size:], "big")
        return _ec_result(curve, x, checks, y)

    if oid == _ED25519_OID:
        curve = "ed25519"
    elif oid == _CURVE25519_OID:
        curve = "curve25519"
    else:
        return {"type": "unsupported", "results": {}}
    if len(point) != 33 or point[0] != 0x40:
        raise ValueError("Invalid OpenPGP 25519 public key")
    return _ec_result(curve, int.from_bytes(point[1:], "big"), checks)


def _parse_key(body, checks, keyrecover):
    stream = BytesIO(body)
    version = _uint(stream, 1)
    if version not in {3, 4}:
        return {"type": "unsupported", "results": {}}
    _read(stream, 6 if version == 3 else 4)
    algorithm = _uint(stream, 1)

    if algorithm in {_ALGO_RSA_ENCRYPT_OR_SIGN, _ALGO_RSA_ENCRYPT_ONLY, _ALGO_RSA_SIGN_ONLY}:
        n, _ = _mpi(stream)
        e, _ = _mpi(stream)
        result = {"type": "rsa", "n": n, "e": e, "bits": n.bit_length()}
        result["results"] = checkrsa(n, e=e, checks=checks, keyrecover=keyrecover)
    elif algorithm == _ALGO_DSA:
        p, _ = _mpi(stream)
        q, _ = _mpi(stream)
        g, _ = _mpi(stream)
        y, _ = _mpi(stream)
        result = {"type": "dsa", "y": y, "p": p, "q": q, "g": g, "bits": p.bit_length()}
        result["results"] = checkdsa(y, p=p, checks=checks)
    elif algorithm in {_ALGO_ELGAMAL_ENCRYPT_ONLY, _ALGO_ELGAMAL_ENCRYPT_OR_SIGN}:
        _p, _ = _mpi(stream)
        _g, _ = _mpi(stream)
        y, _ = _mpi(stream)
        result = {"type": "dh", "y": y, "results": checkall(y, checks=checks)}
    elif algorithm in {_ALGO_ECDH, _ALGO_ECDSA, _ALGO_EDDSA}:
        return _check_curve(stream, algorithm, checks)
    else:
        return {"type": "unsupported", "results": {}}

    if stream.read(1):
        raise ValueError("Unexpected data in OpenPGP key")
    return result


def _decode_armor(data):
    try:
        lines = data.decode("ascii").splitlines()
        blank = lines.index("", 1)
        end = lines.index(_ARMOR_END, blank + 1)
    except (UnicodeDecodeError, ValueError) as ex:
        raise ValueError("Invalid OpenPGP armor") from ex
    if lines[0].encode() != _ARMOR_BEGIN:
        raise ValueError("Invalid OpenPGP armor header")

    content = lines[blank + 1:end]
    checksums = [line[1:] for line in content if line.startswith("=")]
    if len(checksums) > 1:
        raise ValueError("Invalid OpenPGP armor checksum")
    try:
        payload = "".join(line.strip() for line in content if not line.startswith("="))
        decoded = base64.b64decode(payload, validate=True)
        checksum = base64.b64decode(checksums[0], validate=True) if checksums else None
    except (binascii.Error, ValueError) as ex:
        raise ValueError("Invalid OpenPGP armor data") from ex

    if checksum is not None:
        crc = 0xB704CE
        for byte in decoded:
            crc ^= byte << 16
            for _ in range(8):
                crc = (crc << 1) ^ (0x1864CFB if crc & 0x800000 else 0)
        if len(checksum) != 3 or checksum != (crc & 0xFFFFFF).to_bytes(3, "big"):
            raise ValueError("OpenPGP armor checksum mismatch")
    return decoded


def checkopenpgp(data, checks=None, keyrecover=False):
    if isinstance(data, str):
        data = data.encode("ascii", errors="replace")
    if data.startswith(_KEYBOX_HEADER):
        return {"type": "unsupported", "results": {}}
    if data.startswith(_PRIVATE_ARMOR_BEGIN):
        result = "unsupported" if data.rstrip().endswith(_PRIVATE_ARMOR_END) else "unparseable"
        return {"type": result, "results": {}}

    try:
        if data.startswith(_ARMOR_BEGIN):
            data = _decode_armor(data)
        checks = defaultchecks.keys() if checks is None else checks
        keys = []
        for tag, body in _packets(data):
            if tag in {_TAG_SECRET_KEY, _TAG_SECRET_SUBKEY}:
                keys.append({"type": "unsupported", "results": {}})
            elif tag in {_TAG_PUBLIC_KEY, _TAG_PUBLIC_SUBKEY}:
                keys.append(_parse_key(body, checks, keyrecover))
        if not keys:
            return {"type": "notfound", "results": {}}
        return keys[0] if len(keys) == 1 else {"type": "hybrid", "results": keys}
    except (ValueError, OverflowError) as ex:
        return {"type": "unparseable", "results": {}, "errmsg": str(ex)}
