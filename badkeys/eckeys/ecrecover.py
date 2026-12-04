# SPDX-License-Identifier: MIT
#
# Part of badkeys: https://badkeys.info/

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

_CURVES = {"p256": ec.SECP256R1, "p384": ec.SECP384R1, "p521": ec.SECP521R1,
           "secp256k1": ec.SECP256K1}


def ecrecover(d, curve, x=None, y=None):
    if curve not in _CURVES:
        return None
    try:
        privkey = ec.derive_private_key(d, _CURVES[curve]())
    except ValueError:
        return None
    pub = privkey.public_key().public_numbers()
    if (x is not None and pub.x != x) or (y is not None and pub.y != y):
        return None
    pemprivate = privkey.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.TraditionalOpenSSL,
                                       serialization.NoEncryption())
    return pemprivate.decode("ascii")
