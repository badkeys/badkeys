# SPDX-License-Identifier: MIT
# Copyright (c) Hanno Böck
#
# Part of badkeys: https://badkeys.info/

def dsawarnings(y, p=0, q=0, g=0):  # noqa: ARG001
    # DSA is always discouraged,
    # see: https://words.filippo.io/dsa/
    return {"subtest": "dsadiscouraged"}
