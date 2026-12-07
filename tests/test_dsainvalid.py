import pathlib
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa

import badkeys
from badkeys.checks import checkdsa
from badkeys.dsakeys import dsainvalid


class TestDSAInvalid(unittest.TestCase):
    def test_valid(self):
        self.assertFalse(dsainvalid(4, p=23, q=11, g=2))

    def test_invalid(self):
        cases = [
            ("invalid_p", {"p": -23}),
            ("invalid_p", {"p": 0}),
            ("invalid_p", {"p": 2}),
            ("invalid_p", {"p": 25}),
            ("invalid_q", {"q": -11}),
            ("invalid_q", {"q": 0}),
            ("invalid_q", {"q": 1}),
            ("invalid_q", {"q": 9}),
            ("invalid_q", {"q": 23}),
            ("invalid_q", {"q": 29}),
            ("q_not_divisor", {"q": 5}),
            ("invalid_g", {"g": -2}),
            ("invalid_g", {"g": 0}),
            ("invalid_g", {"g": 1}),
            ("invalid_g", {"g": 23}),
            ("invalid_g_order", {"g": 5}),
            ("invalid_y", {"y": -4}),
            ("invalid_y", {"y": 0}),
            ("invalid_y", {"y": 1}),
            ("invalid_y", {"y": 22}),
            ("invalid_y", {"y": 23}),
            ("invalid_y_order", {"y": 5}),
        ]
        for subtest, changes in cases:
            with self.subTest(subtest=subtest, changes=changes):
                values = {"y": 4, "p": 23, "q": 11, "g": 2} | changes
                self.assertEqual(dsainvalid(**values), {"detected": True, "subtest": subtest})

    def test_dispatch(self):
        checks = ["dsainvalid", "dsasparse", "dsawarnings"]
        result = checkdsa(4, 23, checks, q=11, g=2)
        self.assertEqual(result, {"dsawarnings": {"subtest": "dsadiscouraged"}})
        result = checkdsa(5, 23, checks, q=11, g=2)
        self.assertEqual(result["dsainvalid"],
                         {"detected": True, "subtest": "invalid_y_order"})

    def test_zero_parameters_dispatch(self):
        for parameter in ("p", "q", "g"):
            with self.subTest(parameter=parameter):
                parameters = {"p": 23, "q": 11, "g": 2} | {parameter: 0}
                self.assertEqual(checkdsa(4, checks=["dsainvalid"], **parameters),
                                 {"dsainvalid": {"detected": True,
                                                 "subtest": f"invalid_{parameter}"}})

    def test_ssh_public_key(self):
        key = (pathlib.Path(__file__).parent / "data" / "dsa-sshpub-ietf-example.key").read_text()
        result = badkeys.checksshpubkey(key, checks=["dsainvalid"])
        self.assertEqual(result["type"], "dsa")
        self.assertEqual(result["results"], {})

    def test_invalid_public_key(self):
        key = (pathlib.Path(__file__).parent / "data" / "dsa-sshpub-ietf-example.key").read_bytes()
        publickey = serialization.load_ssh_public_key(key)
        parameters = publickey.public_numbers().parameter_numbers
        invalidkey = dsa.DSAPublicNumbers(1, parameters).public_key()
        pem = invalidkey.public_bytes(serialization.Encoding.PEM,
                                      serialization.PublicFormat.SubjectPublicKeyInfo)
        result = badkeys.checkpubkey(pem.decode(), checks=["dsainvalid"])
        self.assertEqual(result["type"], "dsa")
        self.assertEqual(result["results"],
                         {"dsainvalid": {"detected": True, "subtest": "invalid_y"}})


if __name__ == "__main__":
    unittest.main()
