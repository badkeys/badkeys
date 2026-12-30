# SPDX-License-Identifier: MIT
# (c) Hanno Böck

import base64
import json
import os
import pathlib
import unittest

from cryptography.hazmat.primitives import serialization

import badkeys

TDPATH = f"{os.path.dirname(__file__)}/data/"


class TestRSAInvalid(unittest.TestCase):
    def test_no_shared_factor(self):
        for n, e in [(17, 3), (17, 4), (2**127 - 1, 65537),
                     (323, 4), (323, 322), (323, 5), (341, 7), (561, 7)]:
            with self.subTest(n=n, e=e):
                self.assertEqual(badkeys.checkrsa(n, e=e, checks=["rsainvalid"]), {})

    def test_shared_factor(self):
        for n, e, p, q in [(323, 17, 17, 19), (323, 34, 17, 19), (105, 15, 15, 7)]:
            with self.subTest(n=n, e=e):
                self.assertEqual(badkeys.checkrsa(n, e=e, checks=["rsainvalid"]),
                                 {"rsainvalid": {"detected": True, "subtest": "shared_factor",
                                                 "p": p, "q": q}})

    def test_shared_factor_recovery(self):
        result = badkeys.checkrsa(323, e=17, checks=["rsainvalid"], keyrecover=True)["rsainvalid"]
        privatekey = serialization.load_pem_private_key(result["privatekey"].encode(),
                                                        password=None)
        numbers = privatekey.public_key().public_numbers()
        self.assertEqual((numbers.n, numbers.e), (323, 17))
        result = badkeys.checkrsa(55, e=5, checks=["rsainvalid"], keyrecover=True)["rsainvalid"]
        self.assertEqual(result, {"detected": True, "subtest": "shared_factor", "p": 5, "q": 11})

    def test_jwk_invalid_values(self):
        for n, e, subtest in [(323, 17, "shared_factor")]:
            with self.subTest(n=n, e=e):
                key = {"kty": "RSA"}
                for name, value in [("n", n), ("e", e)]:
                    raw = value.to_bytes((value.bit_length() + 7) // 8, byteorder="big")
                    key[name] = base64.urlsafe_b64encode(raw).decode().rstrip("=")
                result = badkeys.checkjwk(key, checks=["rsainvalid"])
                self.assertEqual(result["type"], "rsa")
                self.assertEqual(result["results"]["rsainvalid"]["subtest"], subtest)

    def test_rsainvalid(self):
        key = pathlib.Path(f"{TDPATH}rsa-e1.key").read_text()
        r = badkeys.checkpubkey(key, checks=["rsainvalid"])
        self.assertEqual(r["type"], "unparseable")

        key = pathlib.Path(f"{TDPATH}rsa-e-larger-n.key").read_text()
        r = badkeys.checkpubkey(key, checks=["rsainvalid"])
        self.assertEqual(r["type"], "unparseable")

        key = pathlib.Path(f"{TDPATH}rsa-ok.key").read_text()
        r = badkeys.checkpubkey(key, checks=["rsainvalid"])
        self.assertFalse(r["results"])

        # Regression test for
        # https://github.com/badkeys/badkeys/pull/61
        key = pathlib.Path(f"{TDPATH}jwk-rsa-allzero.jwk").read_text()
        jkey = json.loads(key)
        r = badkeys.checkjwk(jkey, checks=["rsapoly", "rsabias", "rsainvalid"])
        self.assertEqual(r["type"], "rsa")
        self.assertTrue("rsainvalid" in r["results"])
        self.assertTrue(r["results"]["rsainvalid"]["subtest"] == "invalid_n")


if __name__ == "__main__":
    unittest.main()
