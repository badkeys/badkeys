import os
import pathlib
import unittest
from unittest.mock import Mock, patch

import badkeys

TDPATH = f"{os.path.dirname(__file__)}/data/"


class TestFermat(unittest.TestCase):
    def test_perfect_powers(self):
        for base, exponent in [(65537, 3), (65537, 7), (15, 9), (2, 8191)]:
            with self.subTest(base=base, exponent=exponent):
                n = base**exponent
                result = badkeys.checkrsa(n, checks=["fermat"])["fermat"]
                self.assertEqual(result["subtest"], "perfect_power")
                self.assertTrue(result["detected"])
                self.assertEqual(result["p"] * result["q"], n)
                self.assertGreater(result["p"], result["q"])
                self.assertGreater(result["q"], 1)
                self.assertIsInstance(result["p"], int)
                self.assertIsInstance(result["q"], int)

        n = (2**127 - 1)**3
        blocklist = Mock(return_value=False)
        with patch.dict(badkeys.allchecks,
                        {"blocklist": {"type": "all", "function": blocklist}}):
            result = badkeys.checkrsa(n)
        self.assertEqual(result, {"fermat": {"detected": True, "subtest": "perfect_power",
                                           "p": (2**127 - 1)**2, "q": 2**127 - 1}})

    def test_small_power_factors(self):
        for n in [2**3, 3**5, 15**3]:
            with self.subTest(n=n):
                result = badkeys.checkrsa(n, checks=["fermat"])["fermat"]
                self.assertEqual(result["p"] * result["q"], n)

    def test_square_powers(self):
        for n in [65537**2, 15**6]:
            with self.subTest(n=n):
                result = badkeys.checkrsa(n, checks=["fermat"])
                self.assertEqual(result["fermat"]["subtest"], "square")
                self.assertEqual(result["fermat"]["p"] * result["fermat"]["q"], n)

    def test_power_nofinding(self):
        for n in [-27, 0, 1, 5, 2**127 - 1, 65537**3 - 1, 65537**3 + 1]:
            with self.subTest(n=n):
                self.assertEqual(badkeys.checkrsa(n, checks=["fermat"]), {})
        key = pathlib.Path(f"{TDPATH}rsa-ok.key").read_text()
        self.assertEqual(badkeys.checkpubkey(key, checks=["fermat"])["results"], {})

    def test_fermat(self):
        # For this test only we are testing several
        # input formats. Also the test keys differ in
        # the distance of the "close" primes to test
        # different rounds of the fermat check.

        inp = pathlib.Path(f"{TDPATH}rsa-fermat.crt").read_text()
        r = badkeys.checkcrt(inp, ["fermat"])
        self.assertTrue("fermat" in r["results"])
        self.assertTrue(r["bits"] == 2048)
        r = badkeys.detectandcheck(inp, checks=["fermat"])
        self.assertTrue("fermat" in r["results"])
        self.assertTrue(r["bits"] == 2048)

        inp = pathlib.Path(f"{TDPATH}rsa-fermat.csr").read_text()
        r = badkeys.checkcsr(inp, ["fermat"])
        self.assertTrue("fermat" in r["results"])
        self.assertTrue(r["bits"] == 2048)
        r = badkeys.detectandcheck(inp, checks=["fermat"])
        self.assertTrue("fermat" in r["results"])
        self.assertTrue(r["bits"] == 2048)

        inp = pathlib.Path(f"{TDPATH}rsa-fermat-pkcs1.key").read_text()
        r = badkeys.checkpubkey(inp, ["fermat"])
        self.assertTrue("fermat" in r["results"])
        self.assertTrue(r["bits"] == 2048)
        r = badkeys.detectandcheck(inp, checks=["fermat"])
        self.assertTrue("fermat" in r["results"])
        self.assertTrue(r["bits"] == 2048)

        inp = pathlib.Path(f"{TDPATH}rsa-fermat-pkcs8.key").read_text()
        r = badkeys.checkpubkey(inp, checks=["fermat"])
        self.assertTrue("fermat" in r["results"])
        self.assertTrue(r["bits"] == 2048)
        r = badkeys.detectandcheck(inp, checks=["fermat"])
        self.assertTrue("fermat" in r["results"])
        self.assertTrue(r["bits"] == 2048)

        inp = pathlib.Path(f"{TDPATH}rsa-fermat-hexmodulus.txt").read_text()
        n = int(inp, 16)
        r = badkeys.checkrsa(n=n, checks=["fermat"])
        self.assertTrue("fermat" in r)
        # check that Fermat factorization works
        p = r["fermat"]["p"]
        q = r["fermat"]["q"]
        self.assertEqual(p * q, n)

        key = pathlib.Path(f"{TDPATH}rsa-ok.key").read_text()
        r = badkeys.checkpubkey(key, checks=["fermat"])
        self.assertFalse(r["results"])
        self.assertTrue(r["bits"] == 2048)


if __name__ == "__main__":
    unittest.main()
