import gmpy2


def dsainvalid(y, p, q, g):
    if p < 3 or not gmpy2.is_prime(p):
        return {"detected": True, "subtest": "invalid_p"}
    if q < 2 or q >= p or not gmpy2.is_prime(q):
        return {"detected": True, "subtest": "invalid_q"}
    if (p - 1) % q != 0:
        return {"detected": True, "subtest": "q_not_divisor"}
    if not 1 < g < p:
        return {"detected": True, "subtest": "invalid_g"}
    if pow(g, q, p) != 1:
        return {"detected": True, "subtest": "invalid_g_order"}
    if not 1 < y < p - 1:
        return {"detected": True, "subtest": "invalid_y"}
    if pow(y, q, p) != 1:
        return {"detected": True, "subtest": "invalid_y_order"}
    return False
