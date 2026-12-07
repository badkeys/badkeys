import unittest

import badkeys


class TestOpenPgp(unittest.TestCase):

    def test_rsa_encrypt_or_sign(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg4EAAAAAAEAEQEAAQAFEQ==
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "rsa")

    def test_rsa_encrypt_only(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg4EAAAAAAIAEQEAAQAFEQ==
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "rsa")

    def test_rsa_sign_only(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg4EAAAAAAMAEQEAAQAFEQ==
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "rsa")

    def test_dsa(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xhIEAAAAABEABRcAAwUAAgIAAwQ=
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "dsa")

    def test_elgamal_encrypt_only(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg8EAAAAABAABRcAAgIAAwQ=
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "dh")

    def test_elgamal_encrypt_or_sign(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xg8EAAAAABQABRcAAgIAAwQ=
-----END PGP PUBLIC KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key, checks=[])["type"], "dh")

    def test_ecdsa(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xlIEAAAAABMIKoZIzj0DAQcCAwQBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB
AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=[])
        self.assertEqual(result["type"], "ec")
        self.assertEqual(result["curve"], "p256")

    def test_ecdh(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xjgEAAAAABIKKwYBBAGXVQEFAQMBCAcBB0AAAQIDBAUGBwgJCgsMDQ4PEBESExQV
FhcYGRobHB0eHw==
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=[])
        self.assertEqual(result["type"], "ec")
        self.assertEqual(result["curve"], "curve25519")

    def test_eddsa(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEAAAAABYJKwYBBAHaRw8BAQdAAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBka
GxwdHh8=
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=[])
        self.assertEqual(result["type"], "ec")
        self.assertEqual(result["curve"], "ed25519")

    def test_binary_public_key(self):
        packet = bytes.fromhex("c60e0400000000010011010001000511")
        result = badkeys.detectandcheck(packet, checks=[])
        self.assertEqual(result["type"], "rsa")
        self.assertEqual(result["n"], 65537)
        self.assertEqual(result["e"], 17)
        self.assertEqual(result["results"], {})

    def test_armored_rsa_small_factor_key(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xsFNBAAAAAABEADSoSgvu/yyv1nxExKCPUvAZBtfhiKs8YpIcXOSjj8f+eJgkvnd
wMTSYsG6xQx8JPdBEzZAdb4CztZy1KGVW32bpdzCTAGvG24/GEL0dmfqAqb6kj3S
L16Qsv0v2CZuyJU7jGnzgublvwYYBmakYVJmlEBGzaHWBFdpuDqBsPU8pMwcewXO
CkPCFVCetNnVBcZiMST7f3jN1k5gX+nBpKCWnxU5xoAqXC4kR8fAnqjxaLG93CDC
ebFR/cIub6cpvpCG7UgNgUjADmxHmIimkn06Q+A9RqTKAtmhr2/XvMY6BnGF2iUE
RZcFkdFUOyCsGKK/xuogt9b2tXepw3QV3Z6J2nUo1bQtna8fmg9i0P3oeiM5YP+t
rbkDHYtPwWTmRy0WwmQxQYgy3DV4KOIT49ApgcyHJucjVaThWMYibvL92Uvh+N5G
+oUp5kAHXZLUCdkVJdPfoYb/3rsi1JoO4I+IxCd2ub2gG6DSyPI7r4Jdfz2sgR43
TBzIdke6Im/tM6iK4iCTevpQooiwXnuaTRiC1Y29RCllT0qSqHPSmHBY2oDF216+
TPmRDV6uOsLAnM1r/1uV2vM10KxmWN+YmFjSV9sAUMwU8GtmqQvi56lSJipNv+B/
nF/rVZiQY1VIIXm/gVyQvn5qCYiAyEO8S35LYEYO32zPTMKde0OJ0qfHJwARAQAB
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=["smallfactors"])
        self.assertEqual(result["results"]["smallfactors"]["subtest"], "valid")

    def test_armored_rsa_fermat_key(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xsBNBAAAAAABCACQZtO2hKs4mavC70VXcDfEN/E2fcSdI73gz35AgveomOMgyHfT
GsB2trlmxeOEmtECkjRf6oCu9NBW/r+f1ioSgA+YXufjrInVO1gRMXMYKOqTWwNn
ytUSerhvE8eTQRBwWJAifqLBM86N6J0PZYpQ0hV4lYj/ZfwyzchN234/iNXQNV4D
qt1HfUKUb4caizU51MD7yczAMh3SMD8q/ww48UEt/bin04Hx/Nc/ZSejQJJKtkuS
0kKi45w/MaAEHmxlkUfGmyt/vq4k1QsGuML09vHHeiCkZXLUvkIL2/yqTcvjipCm
LiD88L3BY2wr40+v+2Krj5Le4Hfr1h7Wf7TLABEBAAE=
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=["fermat"])
        self.assertEqual(result["bits"], 2048)
        self.assertEqual(result["n"], result["results"]["fermat"]["p"] *
                         result["results"]["fermat"]["q"])

    def test_armored_nonvulnerable_rsa_key(self):
        key = """\
-----BEGIN PGP PUBLIC KEY BLOCK-----

xsBNBAAAAAABCADf7ufedVWdxmQzblF02Sca4B+QozBxhpapAY3gLTXMZCWkm8OZ
cN1Uz5g2LilnBEAKzbVX6HosvLuaJ5gJZnL01X8B+Oi/FkQiesJfefIeAHG1hpX5
u1qMXMUThPc8m+4TmFzorH8prBTU28T6S9ACKsYNxVB7nTSsRx4+B17MGH3BIDTK
T+o9tzyGCtHrPbnlEah3MuAmLq/u5pd29CWEO4jCMhMhx1qSykhfT3F0IjUjMuQR
0dd2viC61Hz8PRShHdFJ+JYvBzgBx0Aa8nRfQcre0JrA8XEahTdiQsg4hrRdgdOU
iq4PKrdZrEgmMz+0NFiUFtiXVQX6odzLgEONABEBAAE=
-----END PGP PUBLIC KEY BLOCK-----
"""
        result = badkeys.detectandcheck(key, checks=["smallfactors", "fermat"])
        self.assertEqual(result["type"], "rsa")
        self.assertFalse(result["results"])

    def test_private_keys_are_unsupported(self):
        key = """\
-----BEGIN PGP PRIVATE KEY BLOCK-----

AA==
-----END PGP PRIVATE KEY BLOCK-----
"""
        self.assertEqual(badkeys.detectandcheck(key)["type"], "unsupported")

    def test_keybox_is_unsupported(self):
        self.assertEqual(badkeys.detectandcheck(b"KBXf").get("type"), "unsupported")

    def test_malformed_packet_is_unparseable(self):
        result = badkeys.detectandcheck(b"\xc6\x05\x04", checks=[])
        self.assertEqual(result["type"], "unparseable")


if __name__ == "__main__":
    unittest.main()
