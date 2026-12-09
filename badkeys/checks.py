import hashlib
import warnings

import cryptography
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    dh,
    dsa,
    ec,
    ed448,
    ed25519,
    mldsa,
    mlkem,
    rsa,
    x448,
    x25519,
)

from .allkeys import blocklist
from .dsakeys import dsasparse, dsawarnings
from .rsakeys import (
    fermat,
    pattern,
    roca,
    rsabias,
    rsainvalid,
    rsapoly,
    rsarecover,
    rsasmalld,
    rsawarnings,
    sharedprimes,
    smallfactors,
    xzbackdoor,
)

try:
    import OpenSSL
    pyopenssl_available = True
except ImportError:
    pyopenssl_available = False


RSA_MAX_SIZE = 8192
DH_MAX_EXPONENT = 65536


def dhrecover(y, p, g, q=None):
    """Recover an exponent for trivial or small-exponent DH keys."""
    if p < 2:
        return None

    generator = g % p
    target = y % p
    if generator == 0:
        if target != 0:
            return None
        x = 1
    elif target == 1:
        x = 0
    else:
        max_exponent = DH_MAX_EXPONENT
        if q is not None:
            if q < 2:
                return None
            max_exponent = min(max_exponent, q - 1)

        value = 1
        x = None
        for exponent in range(1, max_exponent + 1):
            value = value * generator % p
            if value == target:
                x = exponent
                break
            if value == 1:
                break
        if x is None:
            return None

    result = {"detected": True, "x": x}
    try:
        parameters = dh.DHParameterNumbers(p, g, q)
        public = dh.DHPublicNumbers(y, parameters)
        private = dh.DHPrivateNumbers(x, public).private_key()
        result["privatekey"] = private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode("ascii")
    except ValueError as ex:
        result["keyrecover_error"] = str(ex)
    return result


# List of available checks
defaultchecks = {
    "fermat": {
        "type": "rsa",
        "function": fermat,
        "desc": "Fermat factorization / close prime vulnerability",
    },
    "roca": {
        "type": "rsa",
        "function": roca,
        "desc": "Return of the Coopersmith Attack (ROCA) vulnerability",
    },
    "rsainvalid": {
        "type": "rsa",
        "function": rsainvalid,
        "desc": "RSA keys with invalid values",
    },
    "rsapoly": {
        "type": "rsa",
        "function": rsapoly,
        "desc": "0-byte pattern in modulus allowing polynomial factoring",
    },
    "sharedprimes": {
        "type": "rsa",
        "function": sharedprimes,
        "desc": "Shared prime factors (batchgcd)",
    },
    "rsasmalld": {
        "type": "rsa",
        "function": rsasmalld,
        "desc": "RSA small private d (Wiener's attack)",
    },
    "smallfactors": {
        "type": "rsa",
        "function": smallfactors,
        "desc": "Small prime factors (<=65537, usually corrupt)",
    },
    "blocklist": {
        "type": "all",
        "function": blocklist,
        "desc": "Blocklists of compromised keys",
    },
    "dsasparse": {
        "type": "dsa",
        "function": dsasparse,
        "desc": "DSA sparse key vulnerability"
    }
}

warningchecks = {
    "dsawarnings": {
        "type": "dsa",
        "function": dsawarnings,
        "desc": "DSA warnings (always discouraged)"
    },
    "rsawarnings": {
        "type": "rsa",
        "function": rsawarnings,
        "desc": "RSA key size and exponent warnings",
    },
    "rsabias": {
        "type": "rsa",
        "function": rsabias,
        "desc": "RSA modulus with bias of 0/1 bits",
    },
}

# These lead to a problematic rate of false positives and
# have limited value. They may be removed in the future.
extrachecks = {
    "pattern": {
        "type": "rsa",
        "function": pattern,
        "desc": "Implausible repetition pattern in modulus",
    },
    "xzbackdoor": {
        "type": "rsa",
        "function": xzbackdoor,
        "desc": "xz backdoor payload in RSA n",
    },
}

allchecks = defaultchecks | warningchecks | extrachecks

# cryptography warns about SSH DSA keys being deprecated.
# For now, disable the warnings. Needs a better long-term solution.
warnings.filterwarnings("ignore", category=cryptography.utils.CryptographyDeprecationWarning,
                        module="badkeys.checks")


def _checkkey(key, checks, keyrecover=False):
    r = {}
    if isinstance(key, rsa.RSAPublicKey):
        r["type"] = "rsa"
        r["n"] = key.public_numbers().n
        r["e"] = key.public_numbers().e
        r["bits"] = r["n"].bit_length()
        r["results"] = checkrsa(r["n"], e=r["e"], checks=checks, keyrecover=keyrecover)
    elif isinstance(key, ec.EllipticCurvePublicKey):
        r["type"] = "ec"
        r["curve"] = key.curve.name
        # shorter names for standard curves
        if r["curve"].startswith("sec") and r["curve"].endswith("r1"):
            r["curve"] = r["curve"][3:-2]
        r["x"] = key.public_numbers().x
        r["y"] = key.public_numbers().y
        r["results"] = checkall(r["x"], checks=checks)
    elif isinstance(key, dsa.DSAPublicKey):
        r["type"] = "dsa"
        r["y"] = key.public_numbers().y
        r["p"] = key.parameters().parameter_numbers().p
        r["q"] = key.parameters().parameter_numbers().q
        r["g"] = key.parameters().parameter_numbers().g
        r["bits"] = key.key_size
        r["results"] = checkdsa(r["y"], p=r["p"], checks=checks)
    elif isinstance(key, (ed25519.Ed25519PublicKey, x25519.X25519PublicKey,
                          x448.X448PublicKey, ed448.Ed448PublicKey)):
        r["type"] = "ec"
        r["curve"] = str(type(key).__name__).lower()[:-9]
        # convert the raw key into an integer for the blocklist check
        pub_b = key.public_bytes(encoding=serialization.Encoding.Raw,
                                 format=serialization.PublicFormat.Raw)
        r["pub"] = int.from_bytes(pub_b, byteorder="big")
        r["results"] = checkall(r["pub"], checks=checks)
    elif isinstance(key, dh.DHPublicKey):
        r["type"] = "dh"
        try:
            numbers = key.public_numbers()
        except ValueError:
            # happens with e.g. very small (<512) DH keys
            return {"type": "unparseable", "results": {}}
        r["y"] = numbers.y
        r["p"] = numbers.parameter_numbers.p
        r["g"] = numbers.parameter_numbers.g
        r["q"] = numbers.parameter_numbers.q
        r["bits"] = key.key_size
        r["results"] = checkdh(r["y"], p=r["p"], g=r["g"], q=r["q"], checks=checks,
                               keyrecover=keyrecover)
    elif isinstance(key, (mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey,
                          mlkem.MLKEM768PublicKey, mlkem.MLKEM1024PublicKey)):
        r["type"] = type(key).__name__[0:-9].lower()
        r["pub"] = key.public_bytes_raw()
        r["results"] = checkall(r["pub"], checks=checks)
    else:
        r["type"] = "unsupported"
        r["results"] = {}
    spki = key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)
    r["spkisha256"] = hashlib.sha256(spki).hexdigest()
    return r


def checkrsa(n, e=65537, checks=defaultchecks.keys(), keyrecover=False):
    results = {}
    for check in checks:
        if n.bit_length() > RSA_MAX_SIZE and check != "rsawarnings":
            # skip all checks except rsawarnings on excessively large RSA keys
            continue
        callcheck = allchecks[check]["function"]
        if allchecks[check]["type"] == "rsa":
            r = callcheck(n, e=e)
        elif allchecks[check]["type"] == "all":
            r = callcheck(n)
        else:
            continue
        if r is not False:
            pemkey = None
            if keyrecover and "p" in r and "q" in r:
                pemkey = rsarecover(p=r["p"], q=r["q"], n=n, e=e)
            elif keyrecover and "d" in r:
                pemkey = rsarecover(d=r["d"], n=n, e=e)
            if pemkey:
                r["privatekey"] = pemkey
            results[check] = r
    return results


def checkdsa(y, p=0, checks=defaultchecks.keys()):
    results = {}
    for check in checks:
        callcheck = allchecks[check]["function"]
        if allchecks[check]["type"] == "dsa":
            r = callcheck(y, p=p)
        elif allchecks[check]["type"] == "all":
            r = callcheck(y)
        else:
            continue
        if r is not False:
            results[check] = r
    return results


def checkdh(y, p, g, q=None, checks=defaultchecks.keys(), keyrecover=False):
    results = {}
    for check in checks:
        callcheck = allchecks[check]["function"]
        if allchecks[check]["type"] == "dh":
            r = callcheck(y, p=p, g=g, q=q)
        elif allchecks[check]["type"] == "all":
            r = callcheck(y)
        else:
            continue
        if r is not False:
            results[check] = r
    if keyrecover:
        recovered = dhrecover(y, p, g, q)
        if recovered:
            results["dhrecover"] = recovered
    return results


def checkall(x, checks=defaultchecks.keys()):
    results = {}
    for check in checks:
        if allchecks[check]["type"] != "all":
            continue
        callcheck = allchecks[check]["function"]
        r = callcheck(x)
        if r is not False:
            results[check] = r
    return results


def _reterr(rtype, ex):
    return {"type": rtype, "results": {}, "exception": ex.__class__.__name__, "errmsg": str(ex)}


def checkpubkey(rawkey, checks=defaultchecks.keys(), keyrecover=False):
    try:
        key = serialization.load_pem_public_key(rawkey.encode())
    except ValueError as e:
        # ValueError: defect inputs (partial keys, ASN.1 errors), ECDSA with explicit curves,
        #             unknown key types (e.g., ML-DSA)
        return _reterr("unparseable", e)
    except cryptography.exceptions.UnsupportedAlgorithm as e:
        # UnsupportedAlgorithm: Unsupported elliptic curves
        return _reterr("unsupported", e)
    return _checkkey(key, checks, keyrecover=keyrecover)


def checkprivkey(rawkey, checks=defaultchecks.keys(), keyrecover=False):
    try:
        priv = serialization.load_pem_private_key(rawkey.encode(), password=None,
                                                  unsafe_skip_rsa_key_validation=True)
    except ValueError as e:
        # ValueError: defect inputs, unknown key types, explicit curves
        return _reterr("unparseable", e)
    except (cryptography.exceptions.UnsupportedAlgorithm, TypeError) as e:
        # UnsupportedAlgorithm: Unsupported elliptic curves
        # TypeError: passwords-protected keys
        return _reterr("unsupported", e)
    return _checkkey(priv.public_key(), checks, keyrecover=keyrecover)


def checkcrt(rawcert, checks=defaultchecks.keys(), keyrecover=False):
    pubkey = crt = None
    try:
        crt = x509.load_pem_x509_certificate(rawcert.encode())
    except (ValueError, cryptography.x509.base.InvalidVersion) as e:
        eret = _reterr("unparseable", e)
    if crt:
        try:
            pubkey = crt.public_key()
        except (cryptography.exceptions.UnsupportedAlgorithm, ValueError, NotImplementedError) as e:
            # ValueError: unknown key types, explicit curves
            # UnsupportedAlgorithm: unsupported curves
            # NotImplementedError: ? (possibly certificate extension issues)
            eret = _reterr("unsupported", e)
    if not pubkey and pyopenssl_available:
        try:
            ocrt = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_PEM, rawcert)
            pubkey = ocrt.get_pubkey().to_cryptography_key()
        except (OpenSSL.crypto.Error, cryptography.exceptions.UnsupportedAlgorithm,
                ValueError):
            return eret
    if not pubkey and not pyopenssl_available:
        return eret

    return _checkkey(pubkey, checks, keyrecover=keyrecover)


def checkcsr(rawcsr, checks=defaultchecks.keys(), keyrecover=False):
    try:
        csr = x509.load_pem_x509_csr(rawcsr.encode())
    except (ValueError, cryptography.x509.base.InvalidVersion) as e:
        return _reterr("unparseable", e)
    try:
        pubkey = csr.public_key()
    except (cryptography.exceptions.UnsupportedAlgorithm, ValueError) as e:
        # ValueError: unknown key types, explicit curves
        # UnsupportedAlgorithm: unsupported curves
        return _reterr("unsupported", e)
    return _checkkey(pubkey, checks, keyrecover=keyrecover)


def checksshprivkey(sshkey, checks=defaultchecks.keys(), keyrecover=False):
    try:
        pkey = serialization.load_ssh_private_key(sshkey.encode(), password=None,
                                                  unsafe_skip_rsa_key_validation=True)
    except ValueError as e:
        # ValueError: defect keys
        return _reterr("unparseable", e)
    except (cryptography.exceptions.UnsupportedAlgorithm, TypeError) as e:
        # UnsupportedAlgorithm: unsupported key types, e.g., sk-*
        # TypeError: password-protected keys
        return _reterr("unsupported", e)
    pubkey = pkey.public_key()
    if isinstance(pubkey, serialization.ssh.MLDSA44Ed25519PublicKey):
        res1 = _checkkey(pubkey._mldsa_key, checks, keyrecover=keyrecover)
        res2 = _checkkey(pubkey._ed25519_key, checks, keyrecover=keyrecover)
        return {"type": "hybrid", "results": [res1, res2]}
    return _checkkey(pubkey, checks, keyrecover=keyrecover)


def checksshpubkey(sshkey, checks=defaultchecks.keys(), keyrecover=False):
    try:
        pubkey = serialization.load_ssh_public_key(sshkey.encode())
    except ValueError as e:
        # ValueError: defect keys, non-standard DSA keys (!=1024 bit)
        return _reterr("unparseable", e)
    except (cryptography.exceptions.UnsupportedAlgorithm, NotImplementedError) as e:
        # UnsupportedAlgorithm: unsupported key types
        # NotImplementedError: unsupported EC point format
        return _reterr("unsupported", e)
    if isinstance(pubkey, serialization.ssh.MLDSA44Ed25519PublicKey):
        res1 = _checkkey(pubkey._mldsa_key, checks, keyrecover=keyrecover)
        res2 = _checkkey(pubkey._ed25519_key, checks, keyrecover=keyrecover)
        return {"type": "hybrid", "results": [res1, res2]}
    return _checkkey(pubkey, checks, keyrecover=keyrecover)


def detectandcheck(inkey, checks=defaultchecks.keys(), keyrecover=False):
    if "-----BEGIN CERTIFICATE-----" in inkey:
        return checkcrt(inkey, checks, keyrecover=keyrecover)
    if "-----BEGIN CERTIFICATE REQUEST-----" in inkey:
        return checkcsr(inkey, checks, keyrecover=keyrecover)
    if "-----BEGIN PUBLIC KEY-----" in inkey:
        return checkpubkey(inkey, checks, keyrecover=keyrecover)
    if "-----BEGIN RSA PUBLIC KEY-----" in inkey:
        return checkpubkey(inkey, checks, keyrecover=keyrecover)
    if "-----BEGIN PRIVATE KEY-----" in inkey:
        return checkprivkey(inkey, checks, keyrecover=keyrecover)
    if "-----BEGIN RSA PRIVATE KEY-----" in inkey:
        return checkprivkey(inkey, checks, keyrecover=keyrecover)
    if "-----BEGIN DSA PRIVATE KEY-----" in inkey:
        return checkprivkey(inkey, checks, keyrecover=keyrecover)
    if "-----BEGIN EC PRIVATE KEY-----" in inkey:
        return checkprivkey(inkey, checks, keyrecover=keyrecover)
    if "-----BEGIN OPENSSH PRIVATE KEY-----" in inkey:
        return checksshprivkey(inkey, checks, keyrecover=keyrecover)
    if inkey.startswith(("ssh-", "ecdsa-")):
        return checksshpubkey(inkey, checks, keyrecover=keyrecover)
    return {"type": "notfound", "results": {}}
