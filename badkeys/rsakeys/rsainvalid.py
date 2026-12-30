import gmpy2


def rsainvalid(n, e=65537):
    if n < 6:
        return {"detected": True, "subtest": "invalid_n"}
    if e < 3:
        return {"detected": True, "subtest": "invalid_e"}
    if e >= n:
        return {"detected": True, "subtest": "e_too_large"}
    factor = int(gmpy2.gcd(n, e))
    if factor > 1:
        return {"detected": True, "subtest": "shared_factor",
                "p": factor, "q": n // factor}
    return False
