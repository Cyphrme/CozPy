"""Package coz implements Coz, a cryptographic JSON messaging specification.

See https://github.com/Cyphrme/Coz. The Go implementation there is the
reference, and this module behaves the same way. Divergences are noted where
they occur and in README.md.
"""

import base64
import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import NamedTuple

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa

    # pyca 47 has the module but only 48+ wheels can run ML-DSA, so try it.
    mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(32))
except (ImportError, UnsupportedAlgorithm):
    mldsa = None

MAX_SAFE_TIMESTAMP = 2**53 - 1
RVK_MAX_SIZE = 2048  # Max revoke pay size in bytes, against DoS. 0 disables.
# REVOKE_PUB_MAX is the largest pub that revoke puts in pay: ES512's 132
# bytes, the largest classical pub.
REVOKE_PUB_MAX = 132
KEY_CANON = ["alg", "pub"]
CZD_CANON = ["cad", "sig"]


class Code:
    """Code lists Coz's error codes, SCREAMING strings shared by every Coz
    implementation; see Coz's test/errors.json. A failed signature check is not
    an error, so no code covers it."""

    JSON = "JSON"  # Invalid JSON or UTF-8, or trailing data.
    DUPLICATE = "DUPLICATE"  # Duplicate JSON name at any depth.
    NOT_OBJECT = "NOT_OBJECT"  # A value that must be a JSON object.
    MISSING_PAY = "MISSING_PAY"  # No pay.
    TYPE = "TYPE"  # Incorrectly typed field, or invalid b64ut.
    EMPTY = "EMPTY"  # Empty field that must not be empty.
    TIMESTAMP = "TIMESTAMP"  # now or rvk out of range or not an integer.
    UNKNOWN_ALG = "UNKNOWN_ALG"  # Unknown, unsupported, or absent alg.
    ALG_MISMATCH = "ALG_MISMATCH"  # Key, pay, or parameter algs differ.
    TMB_MISMATCH = "TMB_MISMATCH"  # tmb is not the thumbprint of pub.
    CAD_MISMATCH = "CAD_MISMATCH"  # cad is not the digest of pay.
    CZD_MISMATCH = "CZD_MISMATCH"  # czd is not the digest of cad and sig.
    KEY_INCONSISTENT = "KEY_INCONSISTENT"  # Key fields disagree, e.g. pub.
    KEY = "KEY"  # Missing or malformed key material.
    REVOKE_SIZE = "REVOKE_SIZE"  # Revoke pay larger than RVK_MAX_SIZE.
    REVOKED = "REVOKED"  # Signing with a revoked key.


class CozError(ValueError):
    """CozError is raised for invalid Coz input and failed Coz checks. code is
    the error's Code, e.g. "MISSING_PAY". See README.md for
    divergences."""

    def __init__(self, message, code):
        """__init__ sets the message and the error code."""
        super().__init__(message)
        self.code = code


# Hash name: (hashlib name, digest size). SHAKE has a fixed size in Coz.
HASHES = {
    "SHA-224": ("sha224", 28),
    "SHA-256": ("sha256", 32),
    "SHA-384": ("sha384", 48),
    "SHA-512": ("sha512", 64),
    "SHA3-224": ("sha3_224", 28),
    "SHA3-256": ("sha3_256", 32),
    "SHA3-384": ("sha3_384", 48),
    "SHA3-512": ("sha3_512", 64),
    "SHAKE128": ("shake_128", 32),
    "SHAKE256": ("shake_256", 64),
}


class SigAlg(NamedTuple):
    """SigAlg holds the parameters of a Coz signing algorithm."""

    genus: str
    hash: str
    pub_size: int
    prv_size: int
    sig_size: int
    curve: type | None = None  # ECDSA only.
    order: int = 0  # ECDSA only. Curve order N, for low-S.


SIG_ALGS = {
    "ES224": SigAlg("ECDSA", "SHA-224", 56, 28, 56, ec.SECP224R1,
                    0xffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d),
    "ES256": SigAlg("ECDSA", "SHA-256", 64, 32, 64, ec.SECP256R1,
                    0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551),
    "ES384": SigAlg("ECDSA", "SHA-384", 96, 48, 96, ec.SECP384R1,
                    int("ffffffffffffffffffffffffffffffffffffffffffffffff"
                        "c7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)),
    "ES512": SigAlg("ECDSA", "SHA-512", 132, 66, 132, ec.SECP521R1,
                    int("1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                        "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16)),
    "ES256k": SigAlg("ECDSA", "SHA-256", 64, 32, 64, ec.SECP256K1,
                     0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141),
    "Ed25519": SigAlg("EdDSA", "SHA-512", 32, 32, 64),
    "Ed25519ph": SigAlg("EdDSA", "SHA-512", 32, 32, 64),
    "Ed448": SigAlg("EdDSA", "SHAKE256", 57, 57, 114),
    "Ed448ph": SigAlg("EdDSA", "SHAKE256", 57, 57, 114),
    # ML-DSA-65 || Ed25519 for pub (1952 + 32), prv (two 32 byte seeds), and
    # sig (3309 + 64).
    "MLDSA65-Ed25519": SigAlg("CompositeMLDSA", "SHA-512", 1984, 64, 3373),
}

# BLS12-381 is absent, so unknown, since pyca/cryptography has no BLS.
# pyca/cryptography has no prehash EdDSA, so these algs can't sign or verify.
# MLDSA65-Ed25519 needs pyca 48+ with ML-DSA in its backend.
UNSUPPORTED = frozenset({"Ed25519ph", "Ed448ph"} |
                        ({"MLDSA65-Ed25519"} if mldsa is None else set()))

# MLDSA65-Ed25519 is the RFC 10073 composite id-MLDSA65-Ed25519-SHA512 with
# cad as the message and an empty context. The prefix and label bind both
# halves to this composite, so neither verifies as a plain signature of cad.
_MLDSA_PREFIX = b"CompositeAlgorithmSignatures2025"
_MLDSA_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
_MLDSA_PUB = 1952  # Size of the ML-DSA-65 half of pub.
_MLDSA_SEED = 32  # Size of the ML-DSA-65 half of prv.
_MLDSA_SIG = 3309  # Size of the ML-DSA-65 half of sig.

_PYCA_HASHES = {
    "SHA-224": hashes.SHA224,
    "SHA-256": hashes.SHA256,
    "SHA-384": hashes.SHA384,
    "SHA-512": hashes.SHA512,
}


def _mldsa_message(cad):
    """_mldsa_message returns the RFC 10073 message representative M' for cad:
    Prefix || Label || len(ctx) || ctx || SHA-512(cad), with an empty ctx."""
    return _MLDSA_PREFIX + _MLDSA_LABEL + b"\0" + hashlib.sha512(cad).digest()


def now():
    """now returns the current Unix time in seconds."""
    return int(time.time())


def hash_alg(alg):
    """hash_alg returns the hash alg of alg, or alg itself if it is a hash."""
    if alg in HASHES:
        return alg
    return _sig_hash(alg)


def _sig_hash(alg):
    """_sig_hash returns the hash alg of a signing alg, like Go's SEAlg.Hash."""
    p = SIG_ALGS.get(alg)
    return p.hash if p else "UnknownHshAlg"


def digest(hsh, msg):
    """digest hashes msg with the hash alg hsh."""
    if hsh not in HASHES:
        raise CozError(f"Hash: invalid HshAlg {_quote(hsh)}", Code.UNKNOWN_ALG)
    name, size = HASHES[hsh]
    h = hashlib.new(name, msg)
    return h.digest(size) if name.startswith("shake") else h.digest()


def gen_czd(hsh, cad, sig):
    """gen_czd returns czd, the digest of canon {"cad": cad, "sig": sig}."""
    b = '{"cad":"' + b64_encode(cad) + '","sig":"' + b64_encode(sig) + '"}'
    return digest(hsh, b.encode())


_B64UT = re.compile(r"[A-Za-z0-9_-]*")


def b64_encode(b):
    """b64_encode encodes b as b64ut, URL safe base64 without padding."""
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64_decode(s):
    """b64_decode decodes b64ut. It rejects padding and non-canonical trailing
    bits, so each value has exactly one encoding."""
    if isinstance(s, (bytes, bytearray)):
        s = bytes(s).decode("ascii", "replace")
    if not isinstance(s, str) or not _B64UT.fullmatch(s) or len(s) % 4 == 1:
        raise CozError(f"B64: illegal base64 data {s!r}", Code.TYPE)
    b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64_encode(b) != s:
        raise CozError(f"B64: non-canonical base64 data {s!r}", Code.TYPE)
    return b


def _b64(ctx, v):
    """_b64 decodes the JSON value v as b64ut. ctx names the field in errors."""
    if not isinstance(v, str):
        raise CozError(f"{ctx} must be a string", Code.TYPE)
    try:
        return b64_decode(v)
    except CozError as e:
        raise CozError(f"{ctx}: {e}", e.code) from None


class _Int(int):
    """_Int is a JSON integer that keeps its raw token, to reject -0."""


class _Float(float):
    """_Float is a JSON number with a fraction or exponent, kept raw."""


def _int(s):
    """_int parses a JSON integer token into _Int."""
    i = _Int(s)
    i.raw = s
    return i


def _float(s):
    """_float parses a JSON fraction or exponent token into _Float."""
    f = _Float(s)
    f.raw = s
    return f


def _constant(s):
    """_constant rejects NaN and Infinity, which Python accepts but JSON
    doesn't."""
    raise CozError(f"Coz: invalid JSON value {s}", Code.JSON)


def _object(pairs):
    """_object builds a dict, erroring on duplicate names."""
    d = {}
    for k, v in pairs:
        if k in d:
            raise CozError(f"Coz: JSON duplicate field {_quote(k)}", Code.DUPLICATE)
        d[k] = v
    return d


_DECODER = json.JSONDecoder(object_pairs_hook=_object, parse_int=_int,
                            parse_float=_float, parse_constant=_constant)
_RAW = json.JSONDecoder()
_WS = re.compile(r"[ \t\n\r]*")
_COMPACT = re.compile(r'("(?:[^"\\]|\\.)*")|[ \t\n\r]+')


def _check_utf8(v):
    """_check_utf8 errors on lone surrogates, which \\u escapes can encode but
    UTF-8 can't."""
    if isinstance(v, str):
        try:
            v.encode()
        except UnicodeEncodeError:
            raise CozError("Coz: invalid UTF-8", Code.JSON) from None
    elif isinstance(v, dict):
        for k, x in v.items():
            _check_utf8(k)
            _check_utf8(x)
    elif isinstance(v, list):
        for x in v:
            _check_utf8(x)


def _loads(raw):
    """_loads parses a single JSON value from str or bytes and returns its text
    and value. It errors on duplicate names at any depth, invalid UTF-8, and
    trailing data."""
    try:
        text = raw if isinstance(raw, str) else bytes(raw).decode()
        text.encode()  # A str may hold lone surrogates.
    except UnicodeError:
        raise CozError("Coz: invalid UTF-8", Code.JSON) from None
    try:
        v = _DECODER.decode(text)
    except json.JSONDecodeError as e:
        raise CozError(f"Coz: invalid JSON: {e}", Code.JSON) from None
    except RecursionError:
        raise CozError("Coz: invalid JSON: nested too deeply", Code.JSON) from None
    if "\\u" in text:
        _check_utf8(v)
    return text, v


def _members(text):
    """_members returns the top-level (name, raw value) pairs of a valid JSON
    object in order. Raw values keep the exact signed bytes of pay."""
    out = []
    i = _WS.match(text).end() + 1  # Past "{".
    while True:
        i = _WS.match(text, i).end()
        if text[i] == "}":
            return out
        if text[i] == ",":
            i = _WS.match(text, i + 1).end()
        name, i = json.decoder.scanstring(text, i + 1)
        i = _WS.match(text, _WS.match(text, i).end() + 1).end()  # Past ":".
        _, end = _RAW.raw_decode(text, i)
        out.append((name, text[i:end]))
        i = end


def _compact(text):
    """_compact removes insignificant whitespace from valid JSON text and keeps
    strings and numbers byte for byte, as Go's jsontext Compact does."""
    return _COMPACT.sub(lambda m: m.group(1) or "", text)


def _quote(s):
    """_quote returns s as a JSON string."""
    return marshal(s)


def marshal(v):
    """marshal returns v as compact JSON without HTML escaping. Like Go, it
    escapes U+2028 and U+2029."""
    s = json.dumps(v, ensure_ascii=False, separators=(",", ":"),
                   allow_nan=False)
    s = s.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    _loads(s)  # Rejects lone surrogates.
    return s


def check_json(raw):
    """check_json checks that raw is a single JSON value with valid UTF-8 and no
    duplicate names. It returns the top-level names of an object, else None."""
    _, v = _loads(raw)
    return list(v) if isinstance(v, dict) else None


def canon(raw):
    """canon returns the top-level names of the JSON object raw in order."""
    names = check_json(raw)
    if names is None:
        raise CozError("Canon: JSON value is not an object", Code.NOT_OBJECT)
    return names


def canonical(raw, can=None):
    """canonical returns raw compacted, or if can is given, the JSON object raw
    with only the names in can, in can's order."""
    text, v = _loads(raw)
    if can is None:
        return _compact(text)
    if v is None:  # Go unmarshals null into an empty map.
        return "{}"
    if not isinstance(v, dict):
        raise CozError("Canon: JSON value is not an object", Code.TYPE)
    m = dict(_members(text))
    names = [k for i, k in enumerate(can) if k in m and k not in can[:i]]
    return "{" + ",".join(_quote(k) + ":" + _compact(m[k]) for k in names) + "}"


def canonical_hash(raw, can, hsh):
    """canonical_hash returns the digest of canonical(raw, can)."""
    return digest(hsh, canonical(raw, can).encode())


def _raw(v):
    """_raw returns the JSON text of a parsed value, for errors."""
    return getattr(v, "raw", None) or marshal(v)


def _timestamp(v):
    """_timestamp checks that v is an integer in [0, 2^53 - 1]. It rejects -0,
    a second spelling of 0 that would give a different cad."""
    if v is None:
        raise CozError("coz.Timestamp: null is invalid", Code.TIMESTAMP)
    if not isinstance(v, _Int):
        raise CozError(f"coz.Timestamp: value given {_raw(v)} is not an integer", Code.TIMESTAMP)
    if v.raw.startswith("-") or v > MAX_SAFE_TIMESTAMP:
        raise CozError(f"coz.Timestamp: value given {v.raw} is invalid. "
                       f"Must be between 0 and {MAX_SAFE_TIMESTAMP} inclusive", Code.TIMESTAMP)
    return int(v)


@dataclass
class Pay:
    """Pay holds the standard fields of a pay. Custom fields stay in the raw
    pay."""

    alg: str = ""
    now: int = 0
    tmb: bytes = b""
    typ: str = ""
    rvk: int = 0

    def is_revoke(self):
        """is_revoke reports whether pay is a revoke."""
        return 0 < self.rvk <= MAX_SAFE_TIMESTAMP


def parse_pay(raw):
    """parse_pay parses pay and returns its standard fields and its top-level
    names in order. It errors on duplicates, invalid UTF-8, and standard fields
    that are incorrectly typed. Like Go, null gives an empty Pay and no names."""
    if not raw:
        raise CozError("Coz: missing pay", Code.MISSING_PAY)
    text, v = _loads(raw)
    p = Pay()
    if v is None:
        return p, None
    if not isinstance(v, dict):
        raise CozError("Pay.UnmarshalJSON: pay must be an object", Code.NOT_OBJECT)
    for name, x in v.items():
        if name in ("alg", "tmb", "typ", "msg") and not isinstance(x, str):
            raise CozError(f"Pay.UnmarshalJSON: pay.{name} must be a string", Code.TYPE)
        if name == "alg":
            if x == "":  # Present, so it must name an alg.
                raise CozError("Pay.UnmarshalJSON: pay.alg must not be empty", Code.EMPTY)
            p.alg = x
        elif name in ("now", "rvk"):
            setattr(p, name, _timestamp(x))
        elif name == "typ":
            p.typ = x
        elif name in ("tmb", "dig"):
            b = _b64(f"Pay.UnmarshalJSON: pay.{name}", x)
            if not b:
                raise CozError(f"Pay.UnmarshalJSON: pay.{name} must not be empty", Code.EMPTY)
            if name == "tmb":
                p.tmb = b
    size = len(text.encode())
    if p.rvk > 0 and RVK_MAX_SIZE > 0 and size > RVK_MAX_SIZE:
        raise CozError(f"Pay.UnmarshalJSON: revoke message size {size} "
                       f"exceeds RVK_MAX_SIZE {RVK_MAX_SIZE}", Code.REVOKE_SIZE)
    return p, list(v)


@dataclass
class Key:
    """Key is a Coz key. prv, tmb, and pub are bytes, and b64ut in JSON."""

    alg: str = ""
    prv: bytes = b""
    now: int = 0
    tag: str = ""
    rvk: int = 0
    tmb: bytes = b""
    typ: str = ""
    pub: bytes = b""

    @classmethod
    def from_json(cls, raw):
        """from_json parses a key. It errors on duplicates, invalid UTF-8, and
        standard fields that are incorrectly typed. If alg is present, it then
        runs consistent, which sets tmb. Like Go, null gives an empty Key."""
        _, v = _loads(raw)
        k = cls()
        if v is None:
            return k
        if not isinstance(v, dict):
            raise CozError("Key.UnmarshalJSON: key must be an object", Code.NOT_OBJECT)
        for name, x in v.items():
            if name in ("alg", "tag", "typ"):
                if not isinstance(x, str):
                    raise CozError(f"Key.UnmarshalJSON: key.{name} must be a string", Code.TYPE)
                if name == "alg" and x == "":
                    raise CozError("Key.UnmarshalJSON: key.alg must not be empty", Code.EMPTY)
                setattr(k, name, x)
            elif name in ("prv", "tmb", "pub"):
                b = _b64(f"Key.UnmarshalJSON: key.{name}", x)
                if not b:
                    raise CozError(f"Key.UnmarshalJSON: key.{name} must not be empty", Code.EMPTY)
                setattr(k, name, b)
            elif name in ("now", "rvk"):
                setattr(k, name, _timestamp(x))
        if k.alg:
            k.consistent()
        return k

    def to_json(self):
        """to_json returns the key as JSON, omitting empty fields."""
        d = {}
        for name in ("alg", "prv", "now", "tag", "rvk", "tmb", "typ", "pub"):
            v = getattr(self, name)
            if v:
                d[name] = b64_encode(v) if isinstance(v, bytes) else v
        return marshal(d)

    def _params(self):
        """_params returns the SigAlg of key.alg, or None if unknown."""
        return SIG_ALGS.get(self.alg)

    def _ec_pub(self):
        """_ec_pub parses pub (X || Y), which errors if not on the curve."""
        return ec.EllipticCurvePublicKey.from_encoded_point(
            self._params().curve(), b"\x04" + self.pub)

    def _check_pub(self, ctx):
        """_check_pub errors if alg is ECDSA and pub is not on the curve.
        Divergence: Go also checks Ed448 points, which pyca can't."""
        p = self._params()
        # TODO: check Ed448 pub is a valid point once pyca can decode points.
        if p and p.genus == "ECDSA":
            try:
                self._ec_pub()
            except ValueError:
                raise CozError(f"{ctx}: invalid pub for alg {_quote(self.alg)}",
                               Code.KEY) from None

    def _calc_tmb(self):
        """_calc_tmb returns tmb, the digest of canon [alg, pub]. The caller
        must have checked pub."""
        b = '{"alg":' + _quote(self.alg) + ',"pub":"' + b64_encode(self.pub) + '"}'
        return digest(_sig_hash(self.alg), b.encode())

    def _pub_tmb(self, ctx):
        """_pub_tmb checks pub and returns its tmb."""
        p = self._params()
        size = p.pub_size if p else 0
        if len(self.pub) != size:
            raise CozError(f"{ctx}: incorrect pub length for alg {_quote(self.alg)}; "
                           f"expected {size}, given {len(self.pub)}", Code.KEY)
        self._check_pub(ctx)
        return self._calc_tmb()

    def thumbprint(self):
        """thumbprint sets and returns tmb, the digest of canon [alg, pub]. On
        error, tmb is empty."""
        self.tmb = b""
        self.tmb = self._pub_tmb("Thumbprint")
        return self.tmb

    def _calc_pub(self):
        """_calc_pub returns pub calculated from prv, or b"" on error."""
        p = self._params()
        try:
            if p is None:
                return b""
            if p.genus == "ECDSA":
                k = ec.derive_private_key(int.from_bytes(self.prv, "big"), p.curve())
                n = k.public_key().public_numbers()
                half = p.pub_size // 2
                return n.x.to_bytes(half, "big") + n.y.to_bytes(half, "big")
            if p.genus == "CompositeMLDSA":
                if mldsa is None:
                    return b""
                pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(self.prv[:_MLDSA_SEED])
                ed = ed25519.Ed25519PrivateKey.from_private_bytes(self.prv[_MLDSA_SEED:])
                return pq.public_key().public_bytes_raw() + ed.public_key().public_bytes_raw()
            cls = ed448.Ed448PrivateKey if p.pub_size == 57 else ed25519.Ed25519PrivateKey
            return cls.from_private_bytes(self.prv).public_key().public_bytes_raw()
        except ValueError:
            return b""

    def sign(self, dig):
        """sign signs dig, typically cad, with prv. dig is the message, not a
        prehash. sign does not check a coz; see sign_pay and verify_coz."""
        p = self._params()
        size = p.prv_size if p else 0
        if len(self.prv) != size:
            raise CozError(f"Sign: incorrect prv length for alg {_quote(self.alg)}; "
                           f"expected {size}, given {len(self.prv)}", Code.KEY)
        if p is None or self.alg in UNSUPPORTED:
            raise CozError(f"Sign: unsupported alg {_quote(self.alg)}", Code.UNKNOWN_ALG)
        try:
            if p.genus == "ECDSA":
                k = ec.derive_private_key(int.from_bytes(self.prv, "big"), p.curve())
                # pyca hashes dig, so ECDSA signs H(cad) as Go does.
                r, s = decode_dss_signature(k.sign(dig, ec.ECDSA(_PYCA_HASHES[p.hash]())))
                if s > p.order >> 1:  # Low-S, so each signature has one form.
                    s = p.order - s
                half = p.sig_size // 2
                return r.to_bytes(half, "big") + s.to_bytes(half, "big")
            if p.genus == "CompositeMLDSA":
                # Both halves sign M'. pyca's ML-DSA signing is hedged, FIPS
                # 204's default, so the same cad gives a different sig each time.
                m = _mldsa_message(dig)
                pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(self.prv[:_MLDSA_SEED])
                ed = ed25519.Ed25519PrivateKey.from_private_bytes(self.prv[_MLDSA_SEED:])
                return pq.sign(m, _MLDSA_LABEL) + ed.sign(m)
            cls = ed448.Ed448PrivateKey if self.alg == "Ed448" else ed25519.Ed25519PrivateKey
            return cls.from_private_bytes(self.prv).sign(dig)
        except ValueError as e:
            raise CozError(f"Sign: {e}", Code.KEY) from None

    def verify(self, dig, sig):
        """verify reports whether sig is valid over dig, typically cad. sig must
        be exactly the alg's size and, for ECDSA, low-S, so czd is canonical.
        For MLDSA65-Ed25519 both halves must verify. Divergence: Ed25519 (also
        in MLDSA65-Ed25519) and Ed448 use OpenSSL's strict RFC 8032 check, not
        Go's cofactored one, and Ed25519ph and Ed448ph always return False."""
        p = self._params()
        if p is None or self.alg in UNSUPPORTED:
            return False
        if len(self.pub) != p.pub_size or len(sig or b"") != p.sig_size:
            return False
        try:
            if p.genus == "ECDSA":
                half = p.sig_size // 2
                r = int.from_bytes(sig[:half], "big")
                s = int.from_bytes(sig[half:], "big")
                if s > p.order >> 1:
                    return False
                self._ec_pub().verify(encode_dss_signature(r, s), dig,
                                      ec.ECDSA(_PYCA_HASHES[p.hash]()))
            elif p.genus == "CompositeMLDSA":
                m = _mldsa_message(dig)
                # Ed25519 first since it is cheaper, as in Go. Each raises on
                # failure, so both must pass.
                ed25519.Ed25519PublicKey.from_public_bytes(self.pub[_MLDSA_PUB:]).verify(
                    sig[_MLDSA_SIG:], m)
                mldsa.MLDSA65PublicKey.from_public_bytes(self.pub[:_MLDSA_PUB]).verify(
                    sig[:_MLDSA_SIG], m, _MLDSA_LABEL)
            elif self.alg == "Ed25519":
                ed25519.Ed25519PublicKey.from_public_bytes(self.pub).verify(sig, dig)
            else:
                ed448.Ed448PublicKey.from_public_bytes(self.pub).verify(sig, dig)
            return True
        except (InvalidSignature, ValueError):
            return False

    def valid(self):
        """valid reports whether a private key signs a message that its pub
        verifies. It is always False for public keys."""
        try:
            d = digest(_sig_hash(self.alg), b"7AtyaCHO2BAG06z0W1tOQlZFWbhxGgqej4k9-HWP3DE"
                       b"-zshRbrE-69DIfgY704_FDYez7h_rEI1WQVKhv5Hd5Q")
            return self.verify(d, self.sign(d))
        except CozError:
            return False

    def consistent(self):
        """consistent checks that the given fields of a key agree, as far as
        they can be known, and sets pub and tmb when it can. It requires alg and
        at least one of pub, tmb, and prv. A public key may still be
        cryptographically invalid; use verify_coz when a coz is available."""
        if not self.alg:
            raise CozError("Consistent: alg must be set", Code.KEY)
        if not (self.pub or self.tmb or self.prv):
            raise CozError("Consistent: at least one of [pub, tmb, prv] must be set", Code.KEY)
        if self.prv:
            given = self.pub
            self.pub = self._calc_pub()
            if given and given != self.pub:
                raise CozError(f'Consistent: incorrect pub; expected "{b64_encode(self.pub)}", '
                               f'given "{b64_encode(given)}"', Code.KEY_INCONSISTENT)
            if not self.valid():
                raise CozError("Consistent: key is invalid", Code.KEY_INCONSISTENT)
        if self.pub:
            given = self.tmb
            self.tmb = self._pub_tmb("Consistent")
            if given and given != self.tmb:
                raise CozError(f'Consistent: incorrect tmb; expected "{b64_encode(self.tmb)}", '
                               f'given "{b64_encode(given)}"', Code.TMB_MISMATCH)
        size = HASHES.get(_sig_hash(self.alg), ("", 0))[1]
        if len(self.tmb) != size:
            raise CozError(f"Consistent: incorrect tmb length for alg {_quote(self.alg)}; "
                           f"expected {size}, given {len(self.tmb)}", Code.KEY)

    def _sign_json(self, text):
        """_sign_json checks pay against the key, then signs it compacted. It
        refuses a revoked key."""
        p, names = parse_pay(text)
        if names is None:
            raise CozError("Coz: pay must not be null", Code.TYPE)
        # A revoked key must not sign, as in Go. Revoke clears key.rvk while it
        # signs, so revoking still works.
        if self.is_revoked():
            raise CozError("Coz: key is revoked", Code.REVOKED)
        if p.alg and p.alg != self.alg:
            raise CozError(f"SignPay: key.alg {_quote(self.alg)} and pay.alg "
                           f"{_quote(p.alg)} do not match", Code.ALG_MISMATCH)
        if p.tmb and p.tmb != self.tmb:
            raise CozError(f'SignPay: key tmb "{b64_encode(self.tmb)}" and pay.tmb '
                           f'"{b64_encode(p.tmb)}" do not match', Code.TMB_MISMATCH)
        pay = _compact(text)
        return Coz(pay=pay, sig=self.sign(digest(_sig_hash(self.alg), pay.encode())))

    def sign_pay(self, pay):
        """sign_pay signs pay, a dict, and returns a new Coz. If pay has a
        non-zero now, sign_pay first sets it to the current time, as Go does."""
        if pay is None:
            raise CozError("Coz: missing pay", Code.MISSING_PAY)
        if isinstance(pay, dict) and pay.get("now"):
            pay["now"] = now()
        return self.sign_pay_raw(pay)

    def sign_pay_raw(self, pay):
        """sign_pay_raw signs pay, a dict, without changing any field."""
        if pay is None:
            raise CozError("Coz: missing pay", Code.MISSING_PAY)
        return self._sign_json(marshal(pay))

    def sign_pay_json(self, raw):
        """sign_pay_json signs JSON pay, keeping its field order. A non-zero now
        is set to the current time first."""
        if not raw:
            raise CozError("Coz: missing pay", Code.MISSING_PAY)
        text, _ = _loads(raw)
        p, names = parse_pay(text)
        if p.now:
            text = "{" + ",".join(_quote(k) + ":" + (str(now()) if k == "now" else v)
                                  for k, v in _members(text)) + "}"
        return self._sign_json(text)

    def sign_coz(self, cz):
        """sign_coz signs cz.pay and sets cz.sig. cz.pay is updated too, since
        sign_pay_json may set now."""
        c = self.sign_pay_json(cz.pay)
        cz.pay, cz.sig = c.pay, c.sig

    def verify_coz(self, cz):
        """verify_coz verifies cz and checks, when given, that pay.alg matches
        key.alg, key.tmb and pay.tmb are the thumbprint of pub, and cad and czd
        match. It raises CozError on a failed check and returns the signature's
        validity otherwise. Divergence: Ed25519ph and Ed448ph raise."""
        p, _ = parse_pay(cz.pay)
        if p.alg and p.alg != self.alg:
            raise CozError(f"VerifyCoz: key.alg {_quote(self.alg)} and pay.alg "
                           f"{_quote(p.alg)} do not match", Code.ALG_MISMATCH)
        if self.alg in UNSUPPORTED:
            raise CozError(f"VerifyCoz: unsupported alg {_quote(self.alg)}", Code.UNKNOWN_ALG)
        # Compute tmb from pub so a hand-built key can't claim another's tmb.
        tmb = self._pub_tmb("VerifyCoz")
        if self.tmb and self.tmb != tmb:
            raise CozError(f'VerifyCoz: key tmb "{b64_encode(self.tmb)}" does not match its pub',
                           Code.TMB_MISMATCH)
        if p.tmb and p.tmb != tmb:
            raise CozError(f'VerifyCoz: key tmb "{b64_encode(tmb)}" and pay.tmb '
                           f'"{b64_encode(p.tmb)}" do not match', Code.TMB_MISMATCH)
        h = _sig_hash(self.alg)
        cad = digest(h, _compact(_loads(cz.pay)[0]).encode())
        if cz.cad and cz.cad != cad:
            raise CozError(f'VerifyCoz: coz cad "{b64_encode(cz.cad)}" does not match pay',
                           Code.CAD_MISMATCH)
        if cz.czd and cz.czd != gen_czd(h, cad, cz.sig):
            raise CozError(f'VerifyCoz: coz czd "{b64_encode(cz.czd)}" does not match cad and sig',
                           Code.CZD_MISMATCH)
        return self.verify(cad, cz.sig)

    def revoke(self):
        """revoke returns a signed self-revoke coz and sets key.rvk to its
        time. Revoking an already revoked key is allowed, as in Go. revoke
        includes pub in pay when pub is at most 132 bytes."""
        try:
            self.consistent()
        except CozError as e:
            raise CozError(f"Revoke: Coz key is not consistent; {e}", e.code) from None
        t = now()
        # Signing refuses a revoked key, so clear rvk while signing, as Go does.
        rvk, self.rvk = self.rvk, 0
        try:
            pay = {"alg": self.alg, "now": t, "tmb": b64_encode(self.tmb), "rvk": t}
            # Classical keys carry pub in pay so the revoke is self-contained;
            # larger keys go in the coz's key instead (see revoke_with_key).
            if len(self.pub) <= REVOKE_PUB_MAX:
                pay["pub"] = b64_encode(self.pub)
            cz = self.sign_pay_raw(pay)
        except BaseException:
            self.rvk = rvk  # Keep the old rvk if signing fails.
            raise
        self.rvk = t
        return cz

    def revoke_with_key(self):
        """revoke_with_key returns a signed revoke coz with the public key in
        key, for keys whose pub is too large for a revoke pay."""
        cz = self.revoke()
        cz.key = Key(alg=self.alg, pub=self.pub, tmb=self.tmb)  # Never prv.
        return cz

    def is_revoked(self):
        """is_revoked reports whether the key is marked as revoked."""
        return 0 < self.rvk <= MAX_SAFE_TIMESTAMP


def new_key(alg):
    """new_key generates a new key for alg."""
    p = SIG_ALGS.get(alg)
    if p is None or alg in UNSUPPORTED:
        raise CozError(f"NewKey: unsupported alg {_quote(alg)}", Code.UNKNOWN_ALG)
    k = Key(alg=alg)
    if p.genus == "ECDSA":
        d = ec.generate_private_key(p.curve()).private_numbers().private_value
        k.prv = d.to_bytes(p.prv_size, "big")
    elif alg == "Ed448":
        k.prv = ed448.Ed448PrivateKey.generate().private_bytes_raw()
    elif p.genus == "CompositeMLDSA":  # Independent keys, as in Go.
        k.prv = (mldsa.MLDSA65PrivateKey.generate().private_bytes_raw() +
                 ed25519.Ed25519PrivateKey.generate().private_bytes_raw())
    else:
        k.prv = ed25519.Ed25519PrivateKey.generate().private_bytes_raw()
    k.pub = k._calc_pub()
    k.now = now()
    k.thumbprint()
    return k


@dataclass
class Coz:
    """Coz is a signed Coz message. pay is the raw pay JSON, kept exactly
    because sig covers its bytes. parsed is set by meta."""

    pay: str | None = None
    key: Key | None = None
    can: list | None = None
    cad: bytes = b""
    sig: bytes = b""
    czd: bytes = b""
    parsed: Pay | None = None

    @classmethod
    def from_json(cls, raw):
        """from_json parses a coz. It errors on duplicates, invalid UTF-8, and
        standard fields that are incorrectly typed. Empty is not omitted:
        "cad":"" errors, while no cad is fine. Like Go, null gives an empty
        Coz."""
        text, v = _loads(raw)
        cz = cls()
        if v is None:
            return cz
        if not isinstance(v, dict):
            raise CozError("Coz: coz must be an object", Code.NOT_OBJECT)
        raws = dict(_members(text))
        for name, x in v.items():
            if name in ("pay", "key", "can") and x is None:
                raise CozError(f"Coz: {name} must not be null", Code.TYPE)
            if name == "pay":
                cz.pay = raws["pay"]
            elif name == "key":
                cz.key = Key.from_json(raws["key"])
            elif name == "can":
                if not isinstance(x, list) or not all(isinstance(n, str) for n in x):
                    raise CozError("Coz: can must be an array of strings", Code.TYPE)
                cz.can = x
            elif name in ("cad", "sig", "czd"):
                b = _b64(f"Coz: {name}", x)
                if not b:
                    raise CozError(f"Coz: {name} must not be empty", Code.EMPTY)
                setattr(cz, name, b)
        return cz

    def to_json(self):
        """to_json returns the coz as JSON, omitting empty fields."""
        parts = []
        if self.pay:
            parts.append('"pay":' + _compact(_loads(self.pay)[0]))
        if self.key:
            parts.append('"key":' + self.key.to_json())
        if self.can:
            parts.append('"can":' + marshal(self.can))
        for name in ("cad", "sig", "czd"):
            if getattr(self, name):
                parts.append(f'"{name}":"{b64_encode(getattr(self, name))}"')
        return "{" + ",".join(parts) + "}"

    def meta(self):
        """meta sets can, cad, czd, and parsed from pay. pay.alg must be set.
        czd is calculated only if sig is set. meta does no cryptographic
        verification."""
        if self.pay is None:
            raise CozError("Meta: missing pay", Code.MISSING_PAY)
        self.meta_with_alg("")

    def meta_with_alg(self, alg):
        """meta_with_alg is meta for contextual cozies, where alg is known but
        pay.alg may be absent. It errors if both are absent or they differ."""
        self.parsed, names = parse_pay(self.pay)
        alg = alg or self.parsed.alg
        if not alg:  # No alg, so no hash for cad.
            raise CozError("MetaWithAlg: pay.alg or alg parameter must be set", Code.UNKNOWN_ALG)
        if self.parsed.alg and alg != self.parsed.alg:
            raise CozError(f"MetaWithAlg: pay.alg {_quote(self.parsed.alg)} and alg "
                           f"parameter {_quote(alg)} do not match", Code.ALG_MISMATCH)
        h = hash_alg(alg)
        self.cad = digest(h, _compact(_loads(self.pay)[0]).encode())
        if names is None:
            raise CozError("Canon: JSON value is not an object", Code.NOT_OBJECT)
        self.can = names
        self.czd = gen_czd(h, self.cad, self.sig) if self.sig else b""
