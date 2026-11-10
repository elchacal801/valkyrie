"""The signature of a signed Event Webhook POST, checked offline with the standard library.

SendGrid signs the bytes of the ``X-Twilio-Email-Event-Webhook-Timestamp`` header followed by the bytes of the
request body with ECDSA over the curve P-256 (secp256r1) and SHA-256. The signature header holds the signature as
base64 of its DER form (a SEQUENCE of the INTEGERs r and s); the verification key is given by the webhook settings as
base64 of its DER form (a SubjectPublicKeyInfo with the uncompressed point).

Both are parsed strictly: canonical base64, DER with minimal lengths and minimal non-negative integers, nothing
before or after, the key's algorithm and curve identifiers as RFC 5480 writes them, coordinates below the field
prime and on the curve, r and s from 1 to n - 1. A key or signature that is not in that form is malformed
(MalformedKey, MalformedSignature), never read leniently. Verification handles public values only, so nothing here
needs to run in constant time.
"""

import base64
import binascii
import hashlib
import re

# NIST P-256 (FIPS 186-4, D.1.2.3; SEC 2, secp256r1).
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
# SubjectPublicKeyInfo of an uncompressed P-256 point: SEQUENCE { SEQUENCE { OID id-ecPublicKey, OID prime256v1 },
# BIT STRING (no unused bits) of 0x04, X, Y }.
SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
SPKI_BYTES = len(SPKI_PREFIX) + 65
ID_EC_PUBLIC_KEY = bytes.fromhex("2a8648ce3d0201")
PRIME256V1 = bytes.fromhex("2a8648ce3d030107")
MAX_KEY_TEXT = 4096          # characters of a key as given (base64, white space and PEM armor included)
MAX_SIGNATURE_TEXT = 200     # characters of a signature header (a P-256 signature is at most 96)
_ARMOR = re.compile(r"-----(BEGIN|END) PUBLIC KEY-----")
_WS = re.compile(r"[ \t\r\n]+")


class MalformedKey(ValueError):
    """The text is not a P-256 verification key in base64 DER."""


class MalformedSignature(ValueError):
    """The text is not an ECDSA signature in base64 DER."""


# ----- DER ---------------------------------------------------------------------------------------------------------

def _tlv(data: bytes, pos: int, tag: int, what: str) -> tuple[bytes, int]:
    """The content of the DER element with ``tag`` at ``pos`` and the position after it. The length must be in its
    shortest form and lie inside ``data``."""
    if pos >= len(data):
        raise ValueError(f"{what} is missing")
    if data[pos] != tag:
        raise ValueError(f"{what} has tag 0x{data[pos]:02x}, not 0x{tag:02x}")
    if pos + 1 >= len(data):
        raise ValueError(f"{what} has no length")
    n = data[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 2:
            raise ValueError(f"{what} has an indefinite or oversized length")
        if pos + k > len(data):
            raise ValueError(f"{what} has a cut length")
        n = int.from_bytes(data[pos:pos + k], "big")
        if n < 0x80 or (k == 2 and n < 0x100):
            raise ValueError(f"{what} has a length that is not in its shortest form")
        pos += k
    if pos + n > len(data):
        raise ValueError(f"{what} is longer than the data")
    return data[pos:pos + n], pos + n


def _integer(data: bytes, pos: int, what: str) -> tuple[int, int]:
    body, pos = _tlv(data, pos, 0x02, what)
    if not body:
        raise ValueError(f"{what} is empty")
    if body[0] & 0x80:
        raise ValueError(f"{what} is negative")
    if len(body) > 1 and body[0] == 0 and not body[1] & 0x80:
        raise ValueError(f"{what} has a leading zero byte it does not need")
    return int.from_bytes(body, "big"), pos


def _b64(text: str, limit: int, what: str) -> bytes:
    if len(text) > limit:
        raise ValueError(f"{what} is longer than {limit:,} characters")
    if not text:
        raise ValueError(f"{what} is empty")
    try:
        data = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise ValueError(f"{what} is not base64") from None
    if base64.b64encode(data).decode("ascii") != text:
        raise ValueError(f"{what} is not canonical base64")
    return data


# ----- the key -----------------------------------------------------------------------------------------------------

def key_der(text: str) -> bytes:
    """The DER bytes of a verification key as the webhook settings and the console give it: base64, with white space
    and a PEM armor ('-----BEGIN PUBLIC KEY-----') ignored. Raises MalformedKey."""
    if not isinstance(text, str):
        raise MalformedKey("the key is not text")
    if len(text) > MAX_KEY_TEXT:
        raise MalformedKey(f"the key is longer than {MAX_KEY_TEXT:,} characters")
    body = _WS.sub("", _ARMOR.sub("", text))
    try:
        return _b64(body, MAX_KEY_TEXT, "the key")
    except ValueError as e:
        raise MalformedKey(str(e)) from None


def key_sha256(text: str) -> str:
    """The SHA-256 of the key's DER bytes (hex): how a key is named in every output. Raises MalformedKey."""
    return hashlib.sha256(key_der(text)).hexdigest()


def on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def load_public_key(text: str) -> tuple[int, int]:
    """The point (x, y) of a P-256 verification key in base64 DER. Raises MalformedKey for anything else: another
    algorithm or curve, a compressed point, a coordinate that is not below the field prime, a point that is not on
    the curve, or bytes before or after the key."""
    der = key_der(text)
    try:
        spki, end = _tlv(der, 0, 0x30, "the key")
        if end != len(der):
            raise ValueError("bytes follow the key")
        alg, pos = _tlv(spki, 0, 0x30, "the algorithm identifier")
        oid, apos = _tlv(alg, 0, 0x06, "the algorithm")
        if oid != ID_EC_PUBLIC_KEY:
            raise ValueError("the algorithm is not id-ecPublicKey (not an elliptic curve key)")
        curve, apos = _tlv(alg, apos, 0x06, "the curve")
        if curve != PRIME256V1:
            raise ValueError("the curve is not P-256 (prime256v1)")
        if apos != len(alg):
            raise ValueError("bytes follow the curve")
        bits, pos = _tlv(spki, pos, 0x03, "the public key")
        if pos != len(spki):
            raise ValueError("bytes follow the public key")
        if not bits or bits[0] != 0:
            raise ValueError("the public key has unused bits")
        point = bits[1:]
        if point[:1] in (b"\x02", b"\x03"):
            raise ValueError("the point is compressed; the uncompressed form is read")
        if len(point) != 65 or point[0] != 4:
            raise ValueError("the point is not an uncompressed P-256 point (0x04 and two 32-byte coordinates)")
    except ValueError as e:
        raise MalformedKey(str(e)) from None
    x, y = int.from_bytes(point[1:33], "big"), int.from_bytes(point[33:], "big")
    if x >= P or y >= P:
        raise MalformedKey("a coordinate is not below the field prime")
    if not on_curve(x, y):
        raise MalformedKey("the point is not on the curve P-256")
    return x, y


# ----- the signature -----------------------------------------------------------------------------------------------

def load_signature(text: str) -> tuple[int, int]:
    """(r, s) of a signature header value: base64 of DER SEQUENCE { INTEGER r, INTEGER s }, each from 1 to n - 1.
    Raises MalformedSignature."""
    if not isinstance(text, str):
        raise MalformedSignature("the signature is not text")
    try:
        der = _b64(text, MAX_SIGNATURE_TEXT, "the signature")
        seq, end = _tlv(der, 0, 0x30, "the signature")
        if end != len(der):
            raise ValueError("bytes follow the signature")
        r, pos = _integer(seq, 0, "r")
        s, pos = _integer(seq, pos, "s")
        if pos != len(seq):
            raise ValueError("bytes follow s")
        if not (1 <= r < N and 1 <= s < N):
            raise ValueError("r or s is not from 1 to n - 1")
    except ValueError as e:
        raise MalformedSignature(str(e)) from None
    return r, s


# ----- the curve ---------------------------------------------------------------------------------------------------
# Points in Jacobian coordinates (X, Y, Z) with x = X / Z^2 and y = Y / Z^3; None is the point at infinity.

def _double(p):
    if p is None:
        return None
    x, y, z = p
    if y == 0:
        return None
    yy = y * y % P
    s = 4 * x * yy % P
    zz = z * z % P
    m = 3 * (x - zz) * (x + zz) % P          # a = -3
    x3 = (m * m - 2 * s) % P
    return x3, (m * (s - x3) - 8 * yy * yy) % P, 2 * y * z % P


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1, z2z2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2z2 % P, x2 * z1z1 % P
    s1, s2 = y1 * z2 * z2z2 % P, y2 * z1 * z1z1 % P
    if u1 == u2:
        return _double(p) if s1 == s2 else None
    h, r = (u2 - u1) % P, (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    return x3, (r * (v - x3) - s1 * hhh) % P, h * z1 * z2 % P


def _affine(p) -> tuple[int, int] | None:
    if p is None:
        return None
    x, y, z = p
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return x * zi2 % P, y * zi2 * zi % P


def multiply(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    """k times an affine point (None: the point at infinity)."""
    acc, add = None, (point[0], point[1], 1)
    while k > 0:
        if k & 1:
            acc = _add(acc, add)
        add = _double(add)
        k >>= 1
    return _affine(acc)


def _combine(u1: int, u2: int, q: tuple[int, int]) -> tuple[int, int] | None:
    """u1 * G + u2 * Q, both scalars read bit by bit from the top together."""
    g, qj = (G[0], G[1], 1), (q[0], q[1], 1)
    both = _add(g, qj)
    acc = None
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        acc = _double(acc)
        a, b = (u1 >> i) & 1, (u2 >> i) & 1
        if a and b:
            acc = _add(acc, both)
        elif a:
            acc = _add(acc, g)
        elif b:
            acc = _add(acc, qj)
    return _affine(acc)


# ----- verification ------------------------------------------------------------------------------------------------

def _bytes(timestamp) -> bytes:
    if isinstance(timestamp, bytes):
        return timestamp
    return str(timestamp).encode("utf-8", "surrogatepass")


def hasher(timestamp):
    """A SHA-256 object that has read the timestamp header; the body bytes are fed to it as they are read."""
    return hashlib.sha256(_bytes(timestamp))


def digest_of(h) -> int:
    return int.from_bytes(h.digest(), "big")


def digest(timestamp, body: bytes) -> int:
    """SHA-256 of the timestamp header's bytes followed by the body bytes, as the integer ECDSA signs."""
    h = hasher(timestamp)
    h.update(body)
    return digest_of(h)


def verify_digest(key: tuple[int, int], signature: tuple[int, int], e: int) -> bool:
    """Whether ``signature`` (r, s) is the P-256 ECDSA signature of the SHA-256 digest ``e`` under ``key``."""
    r, s = signature
    if not (1 <= r < N and 1 <= s < N) or not on_curve(*key):
        return False
    w = pow(s, -1, N)
    point = _combine(e * w % N, r * w % N, key)
    return point is not None and point[0] % N == r


def verify(key: tuple[int, int], signature: tuple[int, int], timestamp, body: bytes) -> bool:
    """Whether ``signature`` signs the timestamp header followed by ``body`` under ``key``."""
    return verify_digest(key, signature, digest(timestamp, body))
