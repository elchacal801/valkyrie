"""Test keys and signatures for Event Webhook tests: ECDSA over P-256 with SHA-256 and the deterministic nonce of
RFC 6979, so a test signs the same bytes the same way in every run.

The keys are test keys made from a seed text here; none is a key of a SendGrid account. Signing uses the curve
arithmetic of valkyrie_ir.sendgrid.webhook.signature (the module under test), so the signature tests check that
module against vectors made elsewhere: the SendGrid SDK vector and the Wycheproof vectors in
tests/fixtures/sendgrid/webhook/, and the P-256 SHA-256 examples of RFC 6979, appendix A.2.5.
"""

import base64
import hashlib
import hmac
import json

from valkyrie_ir.sendgrid.webhook import signature as S


def private_key(seed: str) -> int:
    """A private key from a seed text: 1 to n - 1."""
    return int.from_bytes(hashlib.sha256(seed.encode()).digest(), "big") % (S.N - 1) + 1


def public_key_b64(d: int) -> str:
    """The verification key of private key ``d`` as the webhook settings give one: base64 of its DER form."""
    x, y = S.multiply(d, S.G)
    return base64.b64encode(S.SPKI_PREFIX + b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")).decode()


def _hmac(k: bytes, data: bytes) -> bytes:
    return hmac.new(k, data, hashlib.sha256).digest()


def nonce(d: int, h1: bytes) -> int:
    """The nonce of RFC 6979, section 3.2, for private key ``d`` and the SHA-256 digest ``h1``."""
    x = d.to_bytes(32, "big")
    h = (int.from_bytes(h1, "big") % S.N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = _hmac(k, v + b"\x00" + x + h)
    v = _hmac(k, v)
    k = _hmac(k, v + b"\x01" + x + h)
    v = _hmac(k, v)
    while True:
        v = _hmac(k, v)
        cand = int.from_bytes(v, "big")
        if 1 <= cand < S.N:
            return cand
        k = _hmac(k, v + b"\x00")
        v = _hmac(k, v)


def _der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def der_signature(r: int, s: int) -> str:
    body = _der_int(r) + _der_int(s)
    return base64.b64encode(b"\x30" + bytes([len(body)]) + body).decode()


def sign_digest(d: int, h1: bytes) -> tuple[int, int]:
    k = nonce(d, h1)
    r = S.multiply(k, S.G)[0] % S.N
    s = pow(k, -1, S.N) * (int.from_bytes(h1, "big") + r * d) % S.N
    assert r and s
    return r, s


def sign(d: int, timestamp: str, body: bytes) -> str:
    """The signature header value SendGrid would send for ``body`` with the timestamp header ``timestamp``."""
    return der_signature(*sign_digest(d, hashlib.sha256(timestamp.encode() + body).digest()))


def body(events: list[dict]) -> bytes:
    """Events in the form SendGrid posts and signs: each event compact with sorted keys, the events separated by a
    comma and CR LF, the array followed by CR LF."""
    return ("[" + ",\r\n".join(json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                               for e in events) + "]\r\n").encode("utf-8")


def headers_block(signature: str, timestamp: str, extra: dict | None = None) -> str:
    """The request headers of one POST as a block of 'Name: value' lines."""
    lines = ["POST /events HTTP/1.1", "Content-Type: application/json", "User-Agent: SendGrid Event API",
             f"X-Twilio-Email-Event-Webhook-Signature: {signature}",
             f"X-Twilio-Email-Event-Webhook-Timestamp: {timestamp}"]
    lines += [f"{k}: {v}" for k, v in (extra or {}).items()]
    return "\r\n".join(lines) + "\r\n"
