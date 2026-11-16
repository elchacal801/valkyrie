"""Pseudonyms of identity values (design section 8): an HMAC-SHA256 of the normalized identifier under a random key
made per case, written as a class prefix and 8 hex characters (``user-1a2b3c4d``, ``device-1a2b3c4d``,
``ip-1a2b3c4d``).

**The key** is 32 random bytes (``os.urandom``) in ``analysis/valkyrie/keys/pseudonym.key``, made the first time a
command that writes pseudonyms runs (``ensure``), through ``Case.guard_output``, with ``O_CREAT | O_EXCL`` (a key is
never replaced) and mode 0600 in a directory of mode 0700. It never leaves the case: no report, result file, audit
entry or terminal line holds it. The audit log records only its ``key_id`` (the first 16 hex characters of an HMAC of
a fixed label under the key), so that ``verify`` can tell a replaced or removed key from the one the pseudonyms were
made with; the id says nothing about the key. Pseudonyms are therefore stable within a case and cannot be reversed
from the outputs alone. A copy of the case keeps its key; a new case of the same evidence gets other pseudonyms.

**Normalization** (``normalized``): the form valkyrie_ir.sendgrid.privacy compares on (NFC, invisible and format
characters removed, NFKC, case folded), white space trimmed, and for a value with one ``@`` the domain in its IDNA
ASCII form, so ``Jo@Bücher.example`` and ``jo@xn--bcher-kva.example`` get one pseudonym. User principal names,
addresses and display names share the class ``user``; device names are ``device``.

Pure Python; no DuckDB, no network.
"""

import hashlib
import hmac
import os
import re
import stat

KEY_DIR = "keys"
KEY_FILE = "pseudonym.key"
KEY_BYTES = 32
CLASSES = ("user", "device", "ip")
TOKEN = re.compile(r"(?<![A-Za-z0-9])(?:user|device|ip)-[0-9a-f]{8}(?![A-Za-z0-9])")
_ID_LABEL = b"valkyrie-ir pseudonym key id"


from valkyrie_ir.case import CaseError


class PseudonymError(CaseError):
    pass


def key_path(case):
    return case.analysis_dir / KEY_DIR / KEY_FILE


def key_id(key: bytes) -> str:
    return hmac.new(key, _ID_LABEL, hashlib.sha256).hexdigest()[:16]


def load(case) -> bytes | None:
    """The case's key, or None when it has none yet. A key file that is not a regular file of KEY_BYTES bytes is an
    error, never replaced."""
    p = key_path(case)
    if not os.path.lexists(p):
        return None
    st = os.lstat(p)
    if not stat.S_ISREG(st.st_mode):
        raise PseudonymError(f"{p} is not a regular file; the pseudonym key cannot be read")
    data = p.read_bytes()
    if len(data) != KEY_BYTES:
        raise PseudonymError(f"{p} does not hold a {KEY_BYTES}-byte key; it is not replaced")
    return data


def ensure(case) -> tuple[bytes, bool]:
    """(key, created): the case's key, made now when it has none (module docstring)."""
    got = load(case)
    if got is not None:
        return got, False
    d = case.guard_output(case.analysis_dir / KEY_DIR)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    target = case.guard_output(d / KEY_FILE)
    key = os.urandom(KEY_BYTES)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, key)
        os.fsync(fd)
    finally:
        os.close(fd)
    return key, True


def normalized(value: str) -> str:
    from valkyrie_ir.sendgrid import privacy
    n = privacy.normalize(str(value)).strip()
    if n.count("@") == 1:
        local, dom = n.split("@")
        n = f"{local}@{privacy.idna_ascii(dom)}"
    return n


def token(key: bytes, cls: str, value: str) -> str:
    """The pseudonym of ``value`` in the class ``cls`` (module docstring)."""
    if cls not in CLASSES:
        raise ValueError(f"pseudonym class {cls!r} is not one of {CLASSES}")
    mac = hmac.new(key, f"{cls}\x00{normalized(value)}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{cls}-{mac[:8]}"
