# SPDX-License-Identifier: MIT
#
# Part of badkeys: https://badkeys.info/

import base64
import os
import pathlib
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import badkeys

TDPATH = f"{os.path.dirname(__file__)}/data/"
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _b64(i, size):
    return base64.urlsafe_b64encode(i.to_bytes(size, "big")).rstrip(b"=").decode()


class TestEcsmall(unittest.TestCase):
    def test_ecsmall(self):
        for fn, curve, d in [
            ("ec-small-d-emudhra.crt", "p384", 4),
            ("ec-p256-small-d.key", "p256", 0xC0),
            ("ec-p256-small-n-minus-d.key", "p256", -0xBA),
            ("ec-p521-small-d.key", "p521", 137),
            ("ec-secp256k1-small-d.key", "secp256k1", 0x42),
        ]:
            inp = pathlib.Path(f"{TDPATH}{fn}").read_text()
            r = badkeys.detectandcheck(inp, checks=["ecsmall"])
            self.assertEqual(r["type"], "ec")
            self.assertEqual(r["curve"], curve)
            self.assertTrue("ecsmall" in r["results"])
            expected = d + P256_N if d < 0 else d
            self.assertEqual(r["results"]["ecsmall"]["d"], expected)

    def test_ecsmall_ok(self):
        # Normal keys and keys outside of the search range
        for fn in ["ec-p256-rfc-example.key", "ec-p384-d-2pow40.key"]:
            inp = pathlib.Path(f"{TDPATH}{fn}").read_text()
            r = badkeys.detectandcheck(inp)
            self.assertEqual(r["type"], "ec")
            self.assertFalse("ecsmall" in r["results"])
        for curve in [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1(), ec.SECP256K1()]:
            key = ec.generate_private_key(curve).public_key()
            pem = key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()
            r = badkeys.checkpubkey(pem, checks=["ecsmall"])
            self.assertFalse(r["results"])

    def test_ecsmall_keyrecover(self):
        inp = pathlib.Path(f"{TDPATH}ec-small-d-emudhra.crt").read_text()
        r = badkeys.checkcrt(inp, checks=["ecsmall"], keyrecover=True)
        privkey = serialization.load_pem_private_key(
            r["results"]["ecsmall"]["privatekey"].encode(), password=None)
        self.assertEqual(privkey.private_numbers().private_value, 4)
        self.assertEqual(privkey.public_key().public_numbers().x, r["x"])
        self.assertEqual(privkey.public_key().public_numbers().y, r["y"])

    def test_ecsmall_jwk(self):
        pub = ec.derive_private_key(0x73, ec.SECP384R1()).public_key().public_numbers()
        jwk = {"kty": "EC", "crv": "P-384", "x": _b64(pub.x, 48), "y": _b64(pub.y, 48)}
        r = badkeys.checkjwk(jwk, checks=["ecsmall"], keyrecover=True)
        self.assertEqual(r["results"]["ecsmall"]["d"], 0x73)
        self.assertEqual(r["y"], pub.y)
        self.assertTrue("privatekey" in r["results"]["ecsmall"])

    def test_ecsmall_dnssec(self):
        # DNSKEY flags 257, protocol 3, algorithm 13 (ECDSAP256SHA256)
        pub = ec.derive_private_key(0x73, ec.SECP256R1()).public_key().public_numbers()
        key = base64.b64encode(pub.x.to_bytes(32, "big") + pub.y.to_bytes(32, "big")).decode()
        r = badkeys.checkdnskey(f"257 3 13 {key}", checks=["ecsmall"])
        self.assertEqual(r["results"]["ecsmall"]["d"], 0x73)


if __name__ == "__main__":
    unittest.main()
