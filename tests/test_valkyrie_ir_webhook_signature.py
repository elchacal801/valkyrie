"""The offline signature check of the Event Webhook (valkyrie_ir.sendgrid.webhook.signature).

Vectors, none made by the module under test:
- tests/fixtures/sendgrid/webhook/sdk_vectors.json: the valid case and the four negative cases of the SendGrid
  Python SDK's test (MIT; see the README.md next to it);
- tests/fixtures/sendgrid/webhook/wycheproof_ecdsa_secp256r1_sha256_test.json: Project Wycheproof's 484 P-256
  SHA-256 verification cases (Apache-2.0), unchanged;
- RFC 6979, appendix A.2.5: the P-256 key and its SHA-256 signatures of "sample" and "test", written out below.
The other inputs are malformed keys and signatures built here.
"""

import ast
import base64
import hashlib
import json
from pathlib import Path

import pytest

from tests import sg_webhook_sign as SG
from valkyrie_ir.sendgrid.config import catalog
from valkyrie_ir.sendgrid.webhook import signature as S

FIX = Path(__file__).parent / "fixtures" / "sendgrid" / "webhook"
V = json.loads((FIX / "sdk_vectors.json").read_text())
W = json.loads((FIX / "wycheproof_ecdsa_secp256r1_sha256_test.json").read_text())
A = V["A"]
BODY = base64.b64decode(A["body_b64"])
# RFC 6979, A.2.5 (ECDSA, 256 bits, prime field).
RFC_X = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
RFC_U = (0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
         0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
RFC_SIGS = {
    b"sample": (0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
                0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
                0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
    b"test": (0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
              0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
              0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083),
}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _key(point: bytes, prefix: bytes = S.SPKI_PREFIX) -> str:
    return _b64(prefix + point)


def _point(x: int, y: int) -> bytes:
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _sig(r: bytes, s: bytes, tail: bytes = b"") -> str:
    body = b"\x02" + bytes([len(r)]) + r + b"\x02" + bytes([len(s)]) + s
    return _b64(b"\x30" + bytes([len(body)]) + body + tail)


# ----- published vectors -------------------------------------------------------------------------------------------

def test_the_sdk_vector_verifies_and_its_negative_cases_do_not():
    key, sig = S.load_public_key(A["public_key"]), S.load_signature(A["signature"])
    assert len(BODY) == 327 and BODY.endswith(b"}]\r\n")
    assert S.verify(key, sig, A["timestamp"], BODY)
    assert S.verify_digest(key, sig, S.digest(A["timestamp"], BODY))
    h = S.hasher(A["timestamp"])
    h.update(BODY[:100])
    h.update(BODY[100:])
    assert S.verify_digest(key, sig, S.digest_of(h))
    assert not S.verify(S.load_public_key(V["other_key"]["public_key"]), sig, A["timestamp"], BODY)
    assert not S.verify(key, S.load_signature(V["other_signature"]["signature"]), A["timestamp"], BODY)
    assert not S.verify(key, sig, A["timestamp"], V["other_payload"]["body"].encode())
    assert not S.verify(key, sig, V["other_timestamp"]["timestamp"], BODY)
    # the body without its CR LF, or with one byte changed, is not what was signed
    assert not S.verify(key, sig, A["timestamp"], BODY[:-2])
    assert not S.verify(key, sig, A["timestamp"], BODY.replace(b"dropped", b"dropqed"))
    assert not S.verify(key, sig, "1600112503", BODY)


def test_every_wycheproof_case_gives_its_published_result():
    assert W["algorithm"] == "ECDSA" and W["numberOfTests"] == 484
    wrong, seen, results = [], 0, set()
    for g in W["testGroups"]:
        assert g["publicKey"]["curve"] == "secp256r1" and g["sha"] == "SHA-256"
        key = S.load_public_key(_b64(bytes.fromhex(g["publicKeyDer"])))
        assert key == (int(g["publicKey"]["wx"], 16), int(g["publicKey"]["wy"], 16))
        for t in g["tests"]:
            seen += 1
            results.add(t["result"])
            e = int.from_bytes(hashlib.sha256(bytes.fromhex(t["msg"])).digest(), "big")
            try:
                ok = S.verify_digest(key, S.load_signature(_b64(bytes.fromhex(t["sig"]))), e)
            except S.MalformedSignature:
                ok = False
            if ok != (t["result"] == "valid"):
                wrong.append((t["tcId"], t["result"], t["comment"]))
    assert seen == 484 and results == {"valid", "invalid"}
    assert wrong == []


def test_rfc_6979_p256_sha256_signatures_verify_and_the_test_signer_reproduces_them():
    assert S.multiply(RFC_X, S.G) == RFC_U
    for msg, (k, r, s) in RFC_SIGS.items():
        h1 = hashlib.sha256(msg).digest()
        e = int.from_bytes(h1, "big")
        assert S.verify_digest(RFC_U, (r, s), e)
        assert not S.verify_digest(RFC_U, (r, s), e ^ 1)
        assert not S.verify_digest(RFC_U, (s, r), e)
        assert SG.nonce(RFC_X, h1) == k and SG.sign_digest(RFC_X, h1) == (r, s)
        assert S.load_signature(SG.der_signature(r, s)) == (r, s)   # s of "test" has a leading zero byte


def test_a_signature_made_with_a_test_key_verifies_only_for_its_key_timestamp_and_body():
    d1, d2 = SG.private_key("signature test key 1"), SG.private_key("signature test key 2")
    k1, k2 = S.load_public_key(SG.public_key_b64(d1)), S.load_public_key(SG.public_key_b64(d2))
    body = SG.body([{"email": "user1@harbor.example", "event": "processed", "timestamp": 1791244800}])
    sig = S.load_signature(SG.sign(d1, "1791244830", body))
    assert S.verify(k1, sig, "1791244830", body)
    assert not S.verify(k2, sig, "1791244830", body)
    assert not S.verify(k1, sig, "1791244831", body)
    assert not S.verify(k1, sig, "1791244830", body + b" ")
    # the other signature of the same digest (n - s) verifies too: ECDSA has two per nonce
    assert S.verify(k1, (sig[0], S.N - sig[1]), "1791244830", body)


def test_a_timestamp_of_any_text_is_hashed_as_its_bytes():
    key, sig = S.load_public_key(A["public_key"]), S.load_signature(A["signature"])
    for ts in ("\u0661\u0666\u0660\u0660", "16001\ud83d", "", b"\xff\xfe", "1600112502 "):
        assert S.verify(key, sig, ts, BODY) is False
    assert S.digest("12", b"34") == S.digest(b"1", b"234") == int(hashlib.sha256(b"1234").hexdigest(), 16)


# ----- keys --------------------------------------------------------------------------------------------------------

def test_a_key_is_read_with_white_space_and_pem_armor_and_named_by_the_sha256_of_its_der_bytes():
    text = A["public_key"]
    der = base64.b64decode(text)
    assert len(der) == S.SPKI_BYTES and der.startswith(S.SPKI_PREFIX)
    pem = "-----BEGIN PUBLIC KEY-----\n" + text[:64] + "\r\n" + text[64:] + "\n-----END PUBLIC KEY-----\n"
    assert S.load_public_key(pem) == S.load_public_key(text) == S.load_public_key("  " + text + "\n")
    assert S.key_sha256(pem) == S.key_sha256(text) == hashlib.sha256(der).hexdigest()
    # the configuration pack names the key of a webhook's settings the same way
    assert catalog.key_sha256(text) == S.key_sha256(text)


def test_a_point_with_x_zero_is_a_valid_key():
    y = pow(S.B, (S.P + 1) // 4, S.P)
    assert y * y % S.P == S.B and S.on_curve(0, y)
    assert S.load_public_key(_key(_point(0, y))) == (0, y)


@pytest.mark.parametrize("text,why", [
    ("", "empty"),
    ("not base64 !!", "not base64"),
    (A["public_key"][:-2] + "h=", "not canonical base64"),
    (A["public_key"][:-4], "longer than the data"),
    (_b64(base64.b64decode(A["public_key"]) + b"\x00"), "bytes follow the key"),
    (_key(_point(1, 1)), "not on the curve"),
    (_key(_point(S.P, 0)), "not below the field prime"),
    (_key(_point(S.G[0], S.G[1] ^ 1)), "not on the curve"),
    (_b64(bytes.fromhex("3039301306072a8648ce3d020106082a8648ce3d030107032200") + b"\x02"
          + S.G[0].to_bytes(32, "big")), "compressed"),
    # secp256k1 (1.3.132.0.10) in place of prime256v1
    (_b64(bytes.fromhex("3056301006072a8648ce3d020106052b8104000a034200") + _point(*S.G)), "not P-256"),
    # rsaEncryption in place of id-ecPublicKey
    (_b64(bytes.fromhex("305b301506092a864886f70d01010106082a8648ce3d030107034200") + _point(*S.G)),
     "not id-ecPublicKey"),
    # the length of the outer SEQUENCE in the long form (BER)
    (_b64(b"\x30\x81\x59" + S.SPKI_PREFIX[2:] + _point(*S.G)), "not in its shortest form"),
    # one unused bit in the BIT STRING
    (_b64(S.SPKI_PREFIX[:-1] + b"\x01" + _point(*S.G)), "unused bits"),
    ("A" * 5000, "longer than"),
])
def test_a_malformed_key_is_refused(text, why):
    with pytest.raises(S.MalformedKey) as e:
        S.load_public_key(text)
    assert why in str(e.value)
    if why in ("empty", "not base64", "not canonical base64", "longer than"):   # not base64 at all: no DER bytes
        with pytest.raises(S.MalformedKey):
            S.key_sha256(text)
    else:
        assert len(S.key_sha256(text)) == 64


def test_load_public_key_refuses_what_is_not_text():
    for v in (None, 5, b"abc", ["a"]):
        with pytest.raises(S.MalformedKey):
            S.load_public_key(v)
        with pytest.raises(S.MalformedSignature):
            S.load_signature(v)


# ----- signatures --------------------------------------------------------------------------------------------------

R32 = (S.N - 2).to_bytes(32, "big")
ONE = b"\x01"


@pytest.mark.parametrize("text,why", [
    ("", "empty"),
    (A["signature"][:-4] + "!!!!", "not base64"),
    (A["signature"] + "\n", "not base64"),
    (" " + A["signature"], "not base64"),
    (A["signature"][:-2] + "N=", "not canonical"),
    (A["signature"][:-4], "longer than the data"),
    (_sig(ONE, ONE, b"\x00"), "bytes follow the signature"),
    (_sig(b"\x00", ONE), "not from 1 to n - 1"),
    (_sig(ONE, b"\x00"), "not from 1 to n - 1"),
    (_sig(b"\x00" + S.N.to_bytes(32, "big"), ONE), "not from 1 to n - 1"),
    (_sig(ONE, b"\x00" + S.N.to_bytes(32, "big")), "not from 1 to n - 1"),
    (_sig(b"\x00\x01", ONE), "leading zero"),
    (_sig(b"\xff", ONE), "negative"),
    (_sig(R32, ONE), "negative"),          # the top bit is set and no zero byte comes before it
    (_sig(b"", ONE), "empty"),
    (_b64(b"\x30\x81\x06\x02\x01\x01\x02\x01\x01"), "not in its shortest form"),
    (_b64(b"\x30\x80\x02\x01\x01\x02\x01\x01\x00\x00"), "indefinite"),
    (_b64(b"\x31\x06\x02\x01\x01\x02\x01\x01"), "tag"),
    (_b64(b"\x30\x03\x02\x01\x01"), "s is missing"),
    (_b64(b"\x30\x09\x02\x01\x01\x02\x01\x01\x02\x01\x01"), "bytes follow s"),
    ("A" * 204, "longer than"),
])
def test_a_malformed_signature_is_refused(text, why):
    with pytest.raises(S.MalformedSignature) as e:
        S.load_signature(text)
    assert why in str(e.value)


def test_verify_digest_refuses_values_outside_their_ranges_without_raising():
    key = S.load_public_key(A["public_key"])
    e = S.digest(A["timestamp"], BODY)
    for sig in ((0, 1), (1, 0), (S.N, 1), (1, S.N), (-1, 1)):
        assert S.verify_digest(key, sig, e) is False
    assert S.verify_digest((1, 1), S.load_signature(A["signature"]), e) is False   # not a point of the curve


def test_the_module_imports_the_standard_library_only():
    tree = ast.parse(Path(S.__file__).read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module)
    assert names == {"base64", "binascii", "hashlib", "re"}
