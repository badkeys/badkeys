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

    def test_rsapoly_divzero(self):
        # The rsapoly test divides the number of set bits in the lower half
        # of the key by the bit length, which can be zero. This needs to
        # be handled separately and caused a crash in previous versions.
        key = pathlib.Path(f"{TDPATH}/rsapoly-divzero-regression.key").read_text()
        r = badkeys.checkpubkey(key, checks=["rsapoly"])
        self.assertTrue(r["type"] == "rsa")


if __name__ == "__main__":
    unittest.main()
