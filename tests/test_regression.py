# Tests for bugs in past versions of badkeys

import os
import pathlib
import unittest

import badkeys

TDPATH = f"{os.path.dirname(__file__)}/data/"


class TestRegressions(unittest.TestCase):
    def test_rsanzero(self):
        # Regression test for https://github.com/badkeys/badkeys/issues/31
        key = pathlib.Path(f"{TDPATH}rsazerozero.key").read_text()
        r = badkeys.checkpubkey(key, checks=["xzbackdoor"])
        self.assertFalse(r["results"])
        key = pathlib.Path(f"{TDPATH}rsanzero.key").read_text()
        r = badkeys.checkpubkey(key, checks=["xzbackdoor"])
        self.assertFalse(r["results"])

    def test_rsa_tiny_n(self):
        # Division by zero in rsapoly/rsabias with n=0 or n=1
        # (some cryptography versions reject n=0 in PEM keys, JWK always passes it)
        allchecks = list(badkeys.allchecks.keys())
        for n in [0, 1]:
            r = badkeys.checkrsa(n, e=65537, checks=allchecks)
            self.assertTrue("rsainvalid" in r)
        r = badkeys.checkjwk({"kty": "RSA", "n": "AA", "e": "AQAB"}, checks=allchecks)
        self.assertTrue("rsainvalid" in r["results"])


if __name__ == "__main__":
    unittest.main()
