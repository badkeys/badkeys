# SPDX-License-Identifier: MIT
# (c) Hanno Böck

import json
import os
import pathlib
import unittest

import badkeys

TDPATH = f"{os.path.dirname(__file__)}/data/"


class TestRSAInvalid(unittest.TestCase):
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
