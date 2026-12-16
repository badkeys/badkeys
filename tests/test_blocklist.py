# SPDX-License-Identifier: MIT
# (c) Hanno Böck
#
# Part of badkeys: https://badkeys.info/

import os
import pathlib
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh

import badkeys
from badkeys.checks import checkdh, dhrecover

TDPATH = f"{os.path.dirname(__file__)}/data/"


class TestBlocklist(unittest.TestCase):

    @unittest.skipUnless(os.environ.get("RUN_ONLINETESTS"), "Skipping blocklist tests")
    def test_rsabl(self):
        key = pathlib.Path(f"{TDPATH}rsa-debianweak.key").read_text()
        r = badkeys.checkpubkey(key, checks=["blocklist"])
        self.assertTrue("blocklist" in r["results"])
        self.assertTrue(r["bits"] == 2048)

        key = pathlib.Path(f"{TDPATH}rsa-ok.key").read_text()
        r = badkeys.checkpubkey(key, checks=["blocklist"])
        self.assertFalse(r["results"])
        self.assertTrue(r["bits"] == 2048)

        # test with a cert that requires the fallback parser
        key = pathlib.Path(f"{TDPATH}fallback/rootagency.crt").read_text()
        r = badkeys.checkcrt(key, checks=["blocklist"])
        # May be changed once github actions has newer OpenSSL
        self.assertTrue(r["type"] in {"rsa", "unsupported"})
        if r["type"] == "rsa":
            self.assertTrue("blocklist" in r["results"])
            self.assertTrue(r["bits"] == 512)

    @unittest.skipUnless(os.environ.get("RUN_ONLINETESTS"), "Skipping blocklist tests")
    def test_ecbl(self):
        key = pathlib.Path(f"{TDPATH}ec-p256-rfc-example.key").read_text()
        r = badkeys.checkpubkey(key, checks=["blocklist"])
        self.assertTrue("blocklist" in r["results"])
        self.assertTrue(r["curve"] == "p256")
        key = pathlib.Path(f"{TDPATH}ed25519-rfc-example.key").read_text()
        r = badkeys.checkpubkey(key, checks=["blocklist"])
        self.assertTrue("blocklist" in r["results"])
        self.assertTrue(r["curve"] == "ed25519")
        key = pathlib.Path(f"{TDPATH}x448-ok.key").read_text()
        r = badkeys.checkpubkey(key, checks=["blocklist"])
        self.assertFalse(r["results"])
        self.assertTrue(r["curve"] == "x448")
        # RFC example ECDSA key with explicit curve encoding
        key = pathlib.Path(f"{TDPATH}ecdsa-explicit-pub.key").read_text()
        r = badkeys.checkpubkey(key, checks=["blocklist"])
        self.assertTrue("blocklist" in r["results"])
        self.assertTrue(r["results"]["blocklist"]["subtest"] == "rfc")
        self.assertTrue(r["curve"] == "p256")

    # Testing key in SSH DSA pubkey format.
    # Python cryptography plans to deprecate this format,
    # we will need to find a solution.
    @unittest.skipUnless(os.environ.get("RUN_ONLINETESTS"), "Skipping blocklist tests")
    def test_dsabl(self):
        key = pathlib.Path(f"{TDPATH}dsa-sshpub-ietf-example.key").read_text()
        r = badkeys.checksshpubkey(key, checks=["blocklist"])
        self.assertTrue("blocklist" in r["results"])
        self.assertTrue(r["bits"] == 1024)

    # Testing key in DH pubkey format.
    # Python cryptography 50.0.0 marks these as deprecated,
    # so we should have a test to notice once it's gone.
    @unittest.skipUnless(os.environ.get("RUN_ONLINETESTS"), "Skipping blocklist tests")
    def test_dhbl(self):
        key = pathlib.Path(f"{TDPATH}dh-ok.key").read_text()
        r = badkeys.checkpubkey(key, checks=["blocklist"])
        self.assertFalse(r["results"])
        self.assertEqual(r["type"], "dh")

    # Test keys in post-quantum formats (ML-DSA/ML-KEM)
    @unittest.skipUnless(os.environ.get("RUN_ONLINETESTS"), "Skipping blocklist tests")
    def test_postquantumbl(self):
        key = pathlib.Path(f"{TDPATH}mldsa44.key").read_text()
        r = badkeys.checkpubkey(key, checks=["blocklist"])
        self.assertTrue("blocklist" in r["results"])
        self.assertTrue(r["results"]["blocklist"]["subtest"] == "rfc")
        self.assertTrue(r["type"] == "mldsa44")
        key = pathlib.Path(f"{TDPATH}mlkem768-private.key").read_text()
        r = badkeys.checkprivkey(key, checks=["blocklist"])
        self.assertTrue("blocklist" in r["results"])
        self.assertTrue(r["results"]["blocklist"]["subtest"] == "rfc")
        self.assertTrue(r["type"] == "mlkem768")
        key = pathlib.Path(f"{TDPATH}mldsa65-cert.crt").read_text()
        r = badkeys.checkcrt(key, checks=["blocklist"])
        self.assertTrue("blocklist" not in r["results"])
        self.assertTrue(r["type"] == "mldsa65")

    # Test keys in post-quantum hybrid formats like mldsa44-ed25519
    # TODO: Add pubkey in mldsa87-p384 format once supported
    @unittest.skipUnless(os.environ.get("RUN_ONLINETESTS"), "Skipping blocklist tests")
    def test_postquantumhybridbl(self):
        key = pathlib.Path(f"{TDPATH}mldsa44-ed25519-sshpriv.key").read_text()
        r = badkeys.detectandcheck(key, checks=["blocklist"])
        self.assertTrue(r["type"] == "hybrid")
        for subresult in r["results"]:
            self.assertTrue("blocklist" in subresult["results"])


class TestDH(unittest.TestCase):
    def test_dh_recovery_is_opt_in(self):
        self.assertEqual(checkdh(8, p=23, g=2, q=11, checks=[]), {})
        result = checkdh(8, p=23, g=2, q=11, checks=[], keyrecover=True)
        self.assertEqual(result["dhrecover"]["x"], 3)

    def test_dh_recovery_stops_when_exponent_is_not_found(self):
        self.assertIsNone(dhrecover(0, p=8191, g=17, q=4095))

    def test_dh_pem_recovery(self):
        pem = pathlib.Path(f"{TDPATH}dh-ok.key").read_bytes()
        parameters = serialization.load_pem_public_key(pem).public_numbers().parameter_numbers
        public = dh.DHPublicNumbers(pow(parameters.g, 3, parameters.p), parameters).public_key()
        public_pem = public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

        result = badkeys.checkpubkey(public_pem.decode(), checks=[], keyrecover=True)
        recovered = result["results"]["dhrecover"]
        self.assertEqual(recovered["x"], 3)
        self.assertIn("BEGIN PRIVATE KEY", recovered["privatekey"])


if __name__ == "__main__":
    unittest.main()
