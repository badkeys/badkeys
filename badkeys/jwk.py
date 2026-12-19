import base64
import binascii

from .checks import checkall, checkec, checkrsa

# See https://www.iana.org/assignments/jose/jose.xhtml
VALIDCURVES = ["P-256", "P-384", "P-521", "Ed25519", "Ed448", "X25519", "X448", "secp256k1"]


def _ub64toint(b64):
    fb64 = b64.replace(" ", "").encode()
    pad = b"=" * ((-len(fb64)) % 4)
    raw = base64.urlsafe_b64decode(fb64 + pad)
    return int.from_bytes(raw, byteorder="big")


def _ub64tobin(b64):
    fb64 = b64.replace(" ", "").encode()
    pad = b"=" * ((-len(fb64)) % 4)
    return base64.urlsafe_b64decode(fb64 + pad)


def checkjwk(key, checks, keyrecover=False):
    r = {}
    if not isinstance(key, dict) or "kty" not in key:
        return {"type": "unparseable", "results": {}}
    try:
        if key["kty"] == "RSA":
            if "n" not in key or "e" not in key or key["n"] == "" or key["e"] == "" \
               or not isinstance(key["n"], str) or not isinstance(key["e"], str):
                return {"type": "unparseable", "results": {}}
            r["type"] = "rsa"
            r["n"] = _ub64toint(key["n"])
            r["e"] = _ub64toint(key["e"])
            r["bits"] = r["n"].bit_length()
            r["results"] = checkrsa(r["n"], e=r["e"], checks=checks, keyrecover=keyrecover)
        elif key["kty"] == "EC":
            if "x" not in key or "y" not in key or key["x"] == "" or key["y"] == "" \
               or not isinstance(key["x"], str) or not isinstance(key["y"], str) \
               or "crv" not in key or key["crv"] not in VALIDCURVES:
                return {"type": "unparseable", "results": {}}
            r["type"] = "ec"
            r["curve"] = key["crv"].lower().replace("-", "")
            r["x"] = _ub64toint(key["x"])
            r["y"] = _ub64toint(key["y"])
            r["results"] = checkec(r["x"], r["y"], r["curve"], checks=checks)
        elif key["kty"] == "OKP":
            if "x" not in key or key["x"] == "" \
               or not isinstance(key["x"], str) \
               or "crv" not in key or key["crv"] not in VALIDCURVES:
                return {"type": "unparseable", "results": {}}
            r["type"] = "ec"
            r["curve"] = key["crv"].lower()
            r["x"] = _ub64toint(key["x"])
            # no y coordinate for ed25519/ed448
            r["results"] = checkec(r["x"], curve=r["curve"], checks=checks)
        elif key["kty"] == "AKP":
            if "alg" not in key or not isinstance(key["alg"], str) or \
               key["alg"] not in {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} or \
               "pub" not in key or not isinstance(key["pub"], str):
                return {"type": "unparseable", "results": {}}
            r["type"] = key["alg"].lower().replace("-", "")
            r["pub"] = _ub64tobin(key["pub"])
            r["results"] = checkall(r["pub"], checks=checks)
        else:
            return {"type": "unsupported", "results": {}}
    except (binascii.Error, UnicodeEncodeError):
        return {"type": "unparseable", "results": {}}
    return r
