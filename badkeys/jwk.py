import base64
import binascii

from .checks import _reterr, checkall, checkecraw, checkrsa

# See https://www.iana.org/assignments/jose/jose.xhtml
VALIDCURVES = ["P-256", "P-384", "P-521", "Ed25519", "Ed448", "X25519", "X448", "secp256k1"]


def _ub64tobytes(b64):
    fb64 = b64.replace(" ", "").encode()
    pad = b"=" * ((-len(fb64)) % 4)
    return base64.urlsafe_b64decode(fb64 + pad)


def _ub64toint(b64):
    return int.from_bytes(_ub64tobytes(b64), byteorder="big")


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
            r["results"] = checkall(r["x"], checks=checks)
        elif key["kty"] == "OKP":
            if "x" not in key or key["x"] == "" \
               or not isinstance(key["x"], str) \
               or "crv" not in key or key["crv"] not in VALIDCURVES:
                return {"type": "unparseable", "results": {}}
            r["type"] = "ec"
            r["curve"] = key["crv"].lower()
            raw = _ub64tobytes(key["x"])
            r["x"] = int.from_bytes(raw, byteorder="big")
            # no y coordinate for ed25519/ed448
            if r["curve"] in {"ed25519", "ed448", "x25519", "x448"}:
                try:
                    r["results"] = checkecraw(raw, r["curve"], checks=checks)
                except ValueError as e:
                    return _reterr("unparseable", e)
            else:
                r["results"] = checkall(r["x"], checks=checks)
        else:
            return {"type": "unsupported", "results": {}}
    except (binascii.Error, UnicodeEncodeError):
        return {"type": "unparseable", "results": {}}
    return r
