import gmpy2


def fermat(n, e=65535):  # noqa: ARG001
    tries = 100

    if n <= 5:
        return False

    start = gmpy2.isqrt(n)

    for c in range(tries + 1):
        a = start + c
        if gmpy2.is_square(a**2 - n):
            break
    else:
        return _perfectpower(n)

    bsq = a**2 - n
    b = gmpy2.isqrt(bsq)
    # Technically it should not matter whether p or q is larger,
    # but some implementations seem to prefer p>q, therefore we
    # use p as the larger prime
    p = a + b
    q = a - b
    debugmsg = f"Fermat factorization after {c} rounds, b={b}"
    ret = {"p": int(p), "q": int(q), "a": int(a), "b": int(b), "debug": debugmsg}
    if b == 0:
        ret["subtest"] = "square"
    return ret


def _perfectpower(n):
    if not gmpy2.is_power(n):
        return False

    # Squares already succeeded in Fermat; only odd prime exponents are needed here.
    exponent = 3
    while True:
        root, exact = gmpy2.iroot(n, exponent)
        if exact:
            q = int(root)
            return {"detected": True, "subtest": "perfect_power", "p": n // q, "q": q}
        exponent = int(gmpy2.next_prime(exponent))
