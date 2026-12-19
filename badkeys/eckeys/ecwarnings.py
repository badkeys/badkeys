# SPDX-License-Identifier: MIT
# Copyright (c) Hanno Böck
#
# Part of badkeys: https://badkeys.info/

def ecwarnings(x, curve=None, y=None):  # noqa: ARG001

    if curve in {"p192", "p224", "p256", "secp256k1", "brainpoolP224r1",
                 "brainpoolP256r1", "ed25519", "x25519"}:
        return {"subtest": "smallcurve"}

    if curve.startswith("brainpool"):
        return {"subtest": "nih"}

    return False
