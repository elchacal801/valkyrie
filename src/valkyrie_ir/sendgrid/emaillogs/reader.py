"""Reading Email Logs evidence: the JSON values of a response file with the offset, length and SHA-256 of each
one's bytes, and the files kept next to it (response headers, request lines, search request bodies).

Numbers are kept as they are written (Num), a key given twice in one object is kept with every value (DupDict), and
a string with an unpaired surrogate escape is found before a record is stored (``stored``). White space is skipped
with one regular-expression match from where the last value ended, so the work grows with the size of the file.
"""

import hashlib
import json
import re
from email.utils import parsedate_to_datetime
from datetime import timezone

MAX_BYTES = 256 * 1024 * 1024      # decompressed bytes of one response file
MAX_DEPTH = 200                    # levels of objects and arrays in a record that is stored
KEEP_HEADERS = ("date",)           # header values kept, with every x-ratelimit-* header; of any other only the name
RATELIMIT_PREFIX = "x-ratelimit-"
MAX_HEADER_VALUE = 200
MAX_REQUEST_LINE = 2000
_WS = re.compile(r"[ \t\r\n]*")
_BOM = "\ufeff"
_STATUS = re.compile(r"HTTP/[0-9](?:\.[0-9])?[ \t]+([0-9]{3})(?:[ \t]+(.*))?\Z")
_REQUEST = re.compile(r"([A-Za-z]{3,10})[ \t]+(\S+)\Z")
_escape = json.encoder.encode_basestring   # a JSON string: control characters, '"' and '\\' escaped, nothing else


class ReadError(ValueError):
    """The file cannot be read as Email Logs evidence; intake refuses it."""


class Num(str):
    """A JSON number, kept as it is written in the file (1.50, -0, an integer of any length)."""
    __slots__ = ()


class DupDict(dict):
    """An object that gives a key more than once: the dict holds the last value of each key, ``repeated`` every
    value of each key given more than once, in file order."""

    def __init__(self, pairs):
        super().__init__()
        self.repeated: dict[str, list] = {}
        seen: dict[str, list] = {}
        for k, v in pairs:
            seen.setdefault(k, []).append(v)
            self[k] = v
        self.repeated = {k: vs for k, vs in seen.items() if len(vs) > 1}


def _pairs(pairs):
    d = dict(pairs)
    return d if len(d) == len(pairs) else DupDict(pairs)


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


_DECODER = json.JSONDecoder(object_pairs_hook=_pairs, parse_float=Num, parse_int=Num, parse_constant=_no_constant)


def clean(s, limit: int = 200) -> str:
    from valkyrie_ir.sendgrid.report import clean as c
    return c(s, limit)


def loads(text: str):
    """One JSON value, decoded as the reader decodes the values of a file."""
    v, end = _DECODER.raw_decode(text, _WS.match(text).end())
    if _WS.match(text, end).end() != len(text):
        raise ValueError("text after the JSON value")
    return v


def read_all(chunks, label) -> bytes:
    """The (decompressed) bytes of a response file, at most MAX_BYTES."""
    parts, n = [], 0
    for c in chunks:
        n += len(c)
        if n > MAX_BYTES:
            raise ReadError(f"{label}: holds more than {MAX_BYTES:,} bytes of responses; request its windows or "
                            f"messages again into smaller files")
        parts.append(c)
    return b"".join(parts)


def decode(data: bytes, label, what: str = "") -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise ReadError(f"{label}: {what}starts with a UTF-16 byte order mark; Email Logs responses are UTF-8 (save "
                        f"the response bytes unchanged)")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ReadError(f"{label}: {what}is not valid UTF-8 (byte {e.start + 1:,})") from None


def kind_of(v) -> str:
    if isinstance(v, dict):
        return "a JSON object"
    if isinstance(v, list):
        return "a JSON array"
    if isinstance(v, Num):
        return "a JSON number"
    if isinstance(v, str):
        return "a JSON string"
    return "the JSON value " + ("null" if v is None else "true" if v is True else "false")


def encodable(s: str) -> bool:
    """Whether a decoded string holds no unpaired surrogate (which a '\\ud800' escape gives)."""
    try:
        s.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


class _Bad(Exception):
    pass


def _canonical(v, depth: int) -> str:
    t = type(v)
    if t is Num:
        return str.__str__(v)
    if t is str:
        if not encodable(v):
            raise _Bad("a string with an unpaired surrogate escape")
        return _escape(v)
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if depth >= MAX_DEPTH:
        raise _Bad(f"nested deeper than {MAX_DEPTH} levels")
    if t is DupDict:
        raise _Bad("duplicate key")
    if t is dict:
        out = []
        for k, x in sorted(v.items()):
            if not encodable(k):
                raise _Bad("a key with an unpaired surrogate escape")
            out.append(_escape(k) + ":" + _canonical(x, depth + 1))
        return "{" + ",".join(out) + "}"
    return "[" + ",".join([_canonical(x, depth + 1) for x in v]) + "]"


def stored(v) -> tuple[str | None, str | None]:
    """(canonical JSON, None) of a record: keys sorted, no white space, numbers as written; or (None, why) for a
    record that cannot be stored: an object with a key given twice ('duplicate key'), a string with an unpaired
    surrogate escape, or nesting deeper than MAX_DEPTH."""
    try:
        return _canonical(v, 0), None
    except _Bad as e:
        return None, str(e)
    except RecursionError:
        return None, f"nested deeper than {MAX_DEPTH} levels"


def _where(text: str, pos: int) -> str:
    return f"line {text.count(chr(10), 0, pos) + 1:,}"


def values(text: str, label, noun: str = "response") -> list[tuple[int, int, object]]:
    """(start, end, value) of every JSON value of ``text``, as character positions: values one after the other (JSON
    Lines among them), and the elements of a top-level array in place of the array."""
    out = []
    n = len(text)
    pos = _WS.match(text, 1 if text[:1] == _BOM else 0).end()

    def one(at: int) -> int:
        try:
            v, end = _DECODER.raw_decode(text, at)
        except json.JSONDecodeError as e:
            raise ReadError(f"{label}: not JSON at {_where(text, e.pos)} ({e.msg}), after {len(out):,} {noun}(s)"
                            ) from None
        except ValueError as e:
            raise ReadError(f"{label}: not JSON ({clean(e, 200)}), after {len(out):,} {noun}(s)") from None
        except RecursionError:
            raise ReadError(f"{label}: {noun} {len(out) + 1:,} is nested too deeply to read") from None
        out.append((at, end, v))
        return end
    while pos < n:
        if text[pos] == "[":
            pos = _WS.match(text, pos + 1).end()
            if text[pos:pos + 1] == "]":
                pos += 1
            else:
                while True:
                    pos = _WS.match(text, one(pos)).end()
                    c = text[pos:pos + 1]
                    if c == ",":
                        pos = _WS.match(text, pos + 1).end()
                    elif c == "]":
                        pos += 1
                        break
                    else:
                        raise ReadError(f"{label}: not JSON at {_where(text, pos)} (',' or ']' expected in the "
                                        f"array of {noun}s)")
        else:
            pos = one(pos)
        pos = _WS.match(text, pos).end()
    return out


def responses(data: bytes, label) -> list[dict]:
    """Every response of a file: {"value", "byte_offset", "byte_length", "response_sha256"}, the offset and length
    being those of the value's bytes in the (decompressed) file."""
    text = decode(data, label)
    if not text.strip(_BOM + " \t\r\n"):
        raise ReadError(f"{label}: the file is empty")
    first = text.lstrip(_BOM + " \t\r\n")[:1]
    if first == "<":
        raise ReadError(f"{label}: starts with '<' (an HTML or XML page, not a JSON response)")
    out, at_char, at_byte = [], 0, 0
    for start, end, v in values(text, label):
        at_byte += len(text[at_char:start].encode("utf-8"))
        b = text[start:end].encode("utf-8")
        out.append({"value": v, "byte_offset": at_byte, "byte_length": len(b),
                    "response_sha256": hashlib.sha256(b).hexdigest()})
        at_char, at_byte = end, at_byte + len(b)
    return out


def header_blocks(data: bytes, label) -> list[dict]:
    """The response header blocks of a headers file, as 'curl -D' writes them, one per response: {"status",
    "date_raw", "date_utc" (naive UTC or None), "ratelimit" ({name: value}), "names" (every header name, as
    written)}. Blocks with a status below 200 ('100 Continue') and a proxy's answer to CONNECT ('200 Connection
    established') are skipped. Only the values of KEEP_HEADERS are kept (X-RateLimit-Reset verbatim, never
    interpreted); of any other header, Authorization among them, only the name."""
    text = data.decode("utf-8", errors="replace")
    if text[:1] == _BOM:
        text = text[1:]
    blocks, cur = [], None
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        m = _STATUS.match(line.strip())
        if m:
            cur = {"status": int(m.group(1)), "date_raw": None, "date_utc": None, "ratelimit": {}, "names": [],
                   "_phrase": (m.group(2) or "").strip().lower()}
            blocks.append(cur)
        elif not line.strip():
            continue
        elif cur is None:
            raise ReadError(f"{label}: does not start with an HTTP status line (a line like 'HTTP/2 200'), so it is "
                            f"not read as response headers")
        elif ":" in line:
            name, _, value = line.partition(":")
            name, value = name.strip(), value.strip()
            cur["names"].append(clean(name, 80))
            low = name.lower()
            if low in KEEP_HEADERS and cur["date_raw"] is None:
                cur["date_raw"] = clean(value, MAX_HEADER_VALUE)
                try:
                    dt = parsedate_to_datetime(value)
                    cur["date_utc"] = (dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo
                                       else dt)
                except (TypeError, ValueError, IndexError, OverflowError):
                    cur["date_utc"] = None
            elif low.startswith(RATELIMIT_PREFIX):
                cur["ratelimit"][clean(name, 80)] = clean(value, MAX_HEADER_VALUE)
        # a line without ':' inside a block (a folded header) holds nothing that is kept
    out = []
    for b in blocks:
        if b["status"] < 200 or (b["status"] == 200 and "connection established" in b["_phrase"]):
            continue
        b.pop("_phrase")
        out.append(b)
    return out


def request_lines(data: bytes, label) -> list[str]:
    """The request lines of a request file ('GET https://api.sendgrid.com/v3/logs/ID'), one per response."""
    text = decode(data, label)
    if text[:1] == _BOM:
        text = text[1:]
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if len(line) > MAX_REQUEST_LINE or not _REQUEST.match(line) or clean(line, MAX_REQUEST_LINE + 10) != line:
            raise ReadError(f"{label}: line {i:,} is not a request line (a method and a URL, such as 'GET "
                            f"https://api.sendgrid.com/v3/logs/ID'): {clean(mask(line[:MAX_REQUEST_LINE]), 120)!r}")
        out.append(line)
    return out


def mask(text: str) -> str:
    """Text read from the evidence as a message, the manifest or the audit log shows it: every address in it as
    <email> (privacy.mask_evidence_text)."""
    from valkyrie_ir.sendgrid.privacy import mask_evidence_text
    return mask_evidence_text(text)


def _part(part: str) -> str:
    """One part of a URL (a path segment, a query parameter, the fragment) as it is kept: the part itself, or
    <email> (after the parameter's name, when that holds none) when it holds an address, percent-encoded or not."""
    from urllib.parse import unquote_plus
    if mask(unquote_plus(part)) == unquote_plus(part) and mask(part) == part:
        return part
    name, eq, _value = part.partition("=")
    if eq and mask(unquote_plus(name)) == unquote_plus(name) and mask(name) == name:
        return f"{name}=<email>"
    return "<email>"


def kept_line(line: str) -> str:
    """A request line as it is kept (the response row, the manifest): a path segment, query parameter or fragment
    that holds an e-mail address is replaced with <email> (a search can repeat a recipient in its URL, and a
    request line can be given on the command line), and a user name or password before the host is left out. Any
    other line is kept as written. A line already kept reads the same again."""
    from urllib.parse import urlsplit, urlunsplit
    method, sep, url = line.partition(" ")
    url = url.strip()
    try:
        u = urlsplit(url)
        host = u.netloc.rpartition("@")[2]
    except ValueError:
        return f"{method} <email>" if mask(line) != line else line
    path = "/".join(_part(x) for x in u.path.split("/"))
    query = "&".join(_part(x) for x in u.query.split("&")) if u.query else ""
    fragment = _part(u.fragment) if u.fragment else ""
    if (host, path, query, fragment) == (u.netloc, u.path, u.query, u.fragment):
        return line
    if mask(host) != host:
        host = "<email>"
    return f"{method} {urlunsplit((u.scheme, host, path, query, fragment))}"


def request_subuser(line: str) -> str | None:
    """The subuser ID a request line names ('?subuser=ID'), '' for the parent account (no such parameter, or an
    empty one), or None when the parameter's value is not a subuser ID (query.SUBUSER_ID): the subuser is then not
    recorded."""
    from urllib.parse import parse_qs, urlsplit
    from valkyrie_ir.sendgrid.emaillogs.query import SUBUSER_ID
    try:
        q = parse_qs(urlsplit(line.split(None, 1)[1]).query)
    except (ValueError, IndexError):
        return ""
    v = [x.strip() for x in q.get("subuser", []) if x.strip()]
    if not v:
        return ""
    return v[0] if len(v) == 1 and SUBUSER_ID.fullmatch(v[0]) else None


def request_bodies(data: bytes, label) -> list:
    """The search request bodies of a request-body file: JSON values one after the other, one per response."""
    text = decode(data, label)
    return [v for _a, _b, v in values(text, label, "request body")]
