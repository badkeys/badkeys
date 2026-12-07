import base64
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, x448, x25519

import badkeys
from badkeys.eckeys import loworder

_KEY_TYPES = {
    "x25519": (x25519.X25519PublicKey, x25519.X25519PrivateKey, 32),
    "x448": (x448.X448PublicKey, x448.X448PrivateKey, 56),
    "ed25519": (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey, 32),
    "ed448": (ed448.Ed448PublicKey, ed448.Ed448PrivateKey, 57),
}


def _pem(pub, curve):
    publickey = _KEY_TYPES[curve][0].from_public_bytes(pub)
    return publickey.public_bytes(serialization.Encoding.PEM,
                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()


class TestLowOrder(unittest.TestCase):
    def test_montgomery(self):
        cases = [
            ("x25519", 2**255 - 19, [
                bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
                bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
            ]),
            ("x448", 2**448 - 2**224 - 1, []),
        ]
        for curve, prime, extra in cases:
            size = _KEY_TYPES[curve][2]
            inputs = [u.to_bytes(size, byteorder="little")
                      for u in (0, 1, prime - 1, prime, prime + 1)] + extra
            if curve == "x25519":
                inputs += [pub[:-1] + bytes([pub[-1] | 0x80]) for pub in inputs]
            for pub in inputs:
                with self.subTest(curve=curve, pub=pub.hex()):
                    result = badkeys.checkpubkey(_pem(pub, curve), checks=["loworder"])
                    self.assertEqual(result["results"],
                                     {"loworder": {"detected": True, "subtest": "low_order"}})
                    privatekey = _KEY_TYPES[curve][1].from_private_bytes(bytes(size))
                    with self.assertRaises(ValueError):  # noqa: PT027
                        privatekey.exchange(_KEY_TYPES[curve][0].from_public_bytes(pub))

    def test_edwards(self):
        order8 = bytes.fromhex(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
        negative_order8 = bytes.fromhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
        for curve, prime in [("ed25519", 2**255 - 19), ("ed448", 2**448 - 2**224 - 1)]:
            size = _KEY_TYPES[curve][2]
            inputs = [y.to_bytes(size, byteorder="little")
                      for y in (0, 1, prime - 1, prime, prime + 1)]
            if curve == "ed25519":
                inputs += [order8, negative_order8]
            inputs += [pub[:-1] + bytes([pub[-1] | 0x80]) for pub in inputs]
            for pub in inputs:
                with self.subTest(curve=curve, pub=pub.hex()):
                    result = badkeys.checkpubkey(_pem(pub, curve), checks=["loworder"])
                    self.assertEqual(result["results"],
                                     {"loworder": {"detected": True, "subtest": "low_order"}})

    def test_normal_keys(self):
        for curve, (_, private_type, _) in _KEY_TYPES.items():
            with self.subTest(curve=curve):
                publickey = private_type.generate().public_key()
                pub = publickey.public_bytes_raw()
                result = badkeys.checkpubkey(_pem(pub, curve), checks=["loworder"])
                self.assertEqual(result["results"], {})
                pub = pub[:-1] + bytes([pub[-1] ^ 0x80])
                self.assertFalse(loworder(pub, curve))
        publickey = ec.generate_private_key(ec.SECP256R1()).public_key()
        pem = publickey.public_bytes(serialization.Encoding.PEM,
                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.assertEqual(badkeys.checkpubkey(pem, checks=["loworder"])["results"], {})

    def test_encoding_boundaries(self):
        self.assertFalse(loworder((2**447).to_bytes(56, byteorder="little"), "x448"))
        self.assertFalse(loworder((2**448).to_bytes(57, byteorder="little"), "ed448"))
        self.assertFalse(loworder((2**255 - 19 + 9).to_bytes(32, byteorder="little"), "x25519"))

    def test_jwk(self):
        for curve, (_, private_type, size) in _KEY_TYPES.items():
            for pub, detected in [(bytes(size), True),
                                  (private_type.generate().public_key().public_bytes_raw(), False)]:
                with self.subTest(curve=curve, detected=detected):
                    key = {"kty": "OKP", "crv": curve.capitalize(),
                           "x": base64.urlsafe_b64encode(pub).decode().rstrip("=")}
                    result = badkeys.checkjwk(key, checks=["loworder"])
                    self.assertEqual(result["type"], "ec")
                    self.assertEqual("loworder" in result["results"], detected)
                    self.assertEqual(result["x"], int.from_bytes(pub, byteorder="big"))

    def test_invalid_length(self):
        for curve, (_, _, size) in _KEY_TYPES.items():
            for length in (size - 1, size + 1):
                with self.subTest(curve=curve, length=length):
                    pub = bytes(length)
                    with self.assertRaises(ValueError):  # noqa: PT027
                        loworder(pub, curve)
                    key = {"kty": "OKP", "crv": curve.capitalize(),
                           "x": base64.urlsafe_b64encode(pub).decode().rstrip("=")}
                    result = badkeys.checkjwk(key, checks=["loworder"])
                    self.assertEqual(result["type"], "unparseable")
                    self.assertEqual(result["exception"], "ValueError")

    def test_default_and_selection(self):
        pub = b"\x01" + bytes(31)
        blocklist = Mock(return_value={"subtest": "test"})
        with patch.dict(badkeys.allchecks,
                        {"blocklist": {"type": "all", "function": blocklist}}):
            result = badkeys.checkpubkey(_pem(pub, "ed25519"))
            self.assertEqual(result["results"]["loworder"],
                             {"detected": True, "subtest": "low_order"})
            self.assertEqual(result["results"]["blocklist"], {"subtest": "test"})
            blocklist.assert_called_once_with(int.from_bytes(pub, byteorder="big"))
            result = badkeys.checkpubkey(_pem(pub, "ed25519"), checks=["blocklist"])
            self.assertEqual(result["results"], {"blocklist": {"subtest": "test"}})
            result = badkeys.checkpubkey(_pem(pub, "ed25519"), checks=[])
            self.assertEqual(result["results"], {})

    def test_ssh(self):
        publickey = ed25519.Ed25519PublicKey.from_public_bytes(b"\x01" + bytes(31))
        ssh = publickey.public_bytes(serialization.Encoding.OpenSSH,
                                     serialization.PublicFormat.OpenSSH).decode()
        result = badkeys.checksshpubkey(ssh, checks=["loworder"])
        self.assertEqual(result["results"],
                         {"loworder": {"detected": True, "subtest": "low_order"}})


if __name__ == "__main__":
    unittest.main()
