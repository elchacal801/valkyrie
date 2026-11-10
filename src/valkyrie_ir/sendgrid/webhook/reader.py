"""Reading Event Webhook evidence: the JSON values of a batch file with the place of each one's bytes, and the
request headers kept with a POST.

``Stream`` is the character stream of the activity exports in JSON (activity_json._Reader: text decoded a chunk at a
time, white space dropped as it is passed, a value that is not complete read again only after at least as much text
again, a value larger than MAX_VALUE_BYTES characters refused), with what a batch file needs added: the byte
position of every character in the (decompressed) file, hashes fed with the bytes passed, a number never cut short
where the text read so far ends, and a value nested too deeply to decode passed over by its brackets (``TooDeep``,
``skip_value``), so that it is one rejected record and not a file that cannot be read. A batch file is UTF-8, and
strict UTF-8 text encodes back to the bytes it was decoded from, so the bytes of a body are the encoded text.

Numbers are kept as they are written, a key given twice is kept with every value (``Repeated``), and a record that
cannot be stored is found before it is staged (``stored``).

Of the request headers of a POST only four values are kept: the two signature headers (verbatim, with the white space
around them stripped), ``Content-Type`` and ``User-Agent``. Of every other header, ``Authorization`` among them, only
the name is kept, and of those at most MAX_HEADER_NAMES names; how many headers a POST had and whether one of them
was ``Authorization`` is counted over all of them.
"""

import hashlib
import json
import math
import re

from valkyrie_ir.sendgrid.activity_json import MAX_VALUE_BYTES, ReadError, _final, _Num, _Reader

MAX_DEPTH = 200                      # levels of objects and arrays in an event that is stored
MAX_EVENT_BYTES = 16 * 1024 * 1024   # bytes of one event in canonical JSON (the line of the staging file)
MAX_HEADER_NAMES = 64                # header names kept per POST
MAX_NAME = 80                        # characters kept of a header name
MAX_HEADER_VALUE = 1024              # characters of a signature or timestamp header that is read
SHOWN_HEADER_VALUE = 200             # characters kept of Content-Type and User-Agent
SIGNATURE = "x-twilio-email-event-webhook-signature"
TIMESTAMP = "x-twilio-email-event-webhook-timestamp"
CONTENT_TYPE, USER_AGENT = "content-type", "user-agent"
KEPT = (SIGNATURE, TIMESTAMP, CONTENT_TYPE, USER_AGENT)
NAMES = {SIGNATURE: "X-Twilio-Email-Event-Webhook-Signature", TIMESTAMP: "X-Twilio-Email-Event-Webhook-Timestamp",
         CONTENT_TYPE: "Content-Type", USER_AGENT: "User-Agent"}
_BOM = "\ufeff"
_HWS = " \t\r\n"
_WS = re.compile(r"[ \t\r\n]*")
_SPACE = re.compile(r"[ \t\r\n]")
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL)
_MARK = re.compile(r'["\[\]{}]')
_STRING_MARK = re.compile(r'["\\]')
_SURROGATE = re.compile("[\ud800-\udfff]")
_NUMBER_TAIL = re.compile(r"(?:\.[0-9]*)?(?:[eE][+-]?[0-9]*)?")
_STATUS_LINE = re.compile(r"HTTP/[0-9](?:\.[0-9])?[ \t]+[0-9]{3}(?:[ \t].*)?\Z")
_REQUEST_LINE = re.compile(r"[A-Za-z]{3,10}[ \t]+\S+(?:[ \t]+HTTP/[0-9](?:\.[0-9])?)?\Z")
_escape = json.encoder.encode_basestring   # a JSON string: control characters, '"' and '\\' escaped, nothing else

__all__ = ["ReadError", "TooDeep", "Repeated", "Stream", "stored", "kind_of", "loads", "spaced", "header_blocks",
           "headers_of", "SIGNATURE", "TIMESTAMP", "MAX_VALUE_BYTES"]


class TooDeep(Exception):
    """The value at the current position is nested too deeply to decode; ``Stream.skip_value`` passes it."""


class Repeated(dict):
    """An object that gives a key more than once: the dict holds the last value of each key, ``repeated`` every
    value of each key given more than once, in file order."""

    def __init__(self, pairs):
        super().__init__()
        seen: dict[str, list] = {}
        for k, v in pairs:
            seen.setdefault(k, []).append(v)
            self[k] = v
        self.repeated = {k: vs for k, vs in seen.items() if len(vs) > 1}


def _pairs(pairs):
    d = dict(pairs)
    return d if len(d) == len(pairs) else Repeated(pairs)


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _decoder():
    return json.JSONDecoder(object_pairs_hook=_pairs, parse_int=_Num, parse_float=_Num, parse_constant=_no_constant)


def clean(s, limit: int = 200) -> str:
    from valkyrie_ir.sendgrid.report import clean as c
    return c(s, limit)


def utf8(s: str) -> str:
    """``s`` with every unpaired surrogate (a ``\\ud800`` escape without its pair, which no UTF-8 text holds)
    replaced by U+FFFD, so that the text can be stored."""
    return _SURROGATE.sub("\ufffd", s) if _SURROGATE.search(s) else s


def kind_of(v) -> str:
    if isinstance(v, dict):
        return "a JSON object"
    if isinstance(v, list):
        return "a JSON array"
    if isinstance(v, _Num):
        return "a JSON number"
    if isinstance(v, str):
        return "a JSON string"
    return "the JSON value " + ("null" if v is None else "true" if v is True else "false")


class Stream(_Reader):
    """The text of a batch file, or of one body, with byte positions. ``tell()`` is the byte position of the current
    character in the (decompressed) bytes; every hash in ``sinks`` is fed the bytes passed while it is there;
    ``file_sha256`` and ``file_bytes`` are those of all the bytes read so far."""

    def __init__(self, chunks, label: str):
        self.at_i, self.at_b = 0, 0          # buf[at_i] is byte at_b
        self.sinks: list = []
        self.lines = 0                       # line breaks in the bytes before buf[at_i]
        self.bom = False                     # the bytes start with a UTF-8 byte order mark
        self.file_sha256, self.file_bytes = hashlib.sha256(), 0
        super().__init__(chunks, label, "utf-8")
        self.json = _decoder()

    def _sync(self, i: int) -> None:
        if i > self.at_i:
            data = self.buf[self.at_i:i].encode("utf-8")
            for h in self.sinks:
                h.update(data)
            self.at_b += len(data)
            self.lines += data.count(b"\n")
            self.at_i = i

    def tell(self) -> int:
        self._sync(self.pos)
        return self.at_b

    def line_no(self) -> int:
        """The line, from 1, of the current character."""
        self._sync(self.pos)
        return self.lines + 1

    def peek_first(self, what: str):
        """The first element of the JSON array at the current position, without moving past anything; None when
        the array is empty, or its first element cannot be decoded from here (it is not valid JSON, is nested too
        deeply or is larger than MAX_VALUE_BYTES characters)."""
        while True:
            n = len(self.buf)
            j = _WS.match(self.buf, self.pos + 1).end()
            try:
                if j >= n:
                    if self.eof:
                        return None
                    self._grow(what)
                    continue
                if self.buf[j] == "]":
                    return None
                return self.json.raw_decode(self.buf, j)[0]
            except json.JSONDecodeError as e:
                if self.eof or _final(e, n):
                    return None
                try:
                    self._grow(what)
                except ReadError:
                    return None
            except (RecursionError, ValueError, ReadError):
                return None

    def more(self) -> bool:
        """Read the next chunk; the text before the current position is counted, hashed and dropped."""
        if self.eof:
            return False
        try:
            chunk = next(self.chunks)
        except StopIteration:
            self.eof, chunk = True, b""
        if self.first and chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
            raise ReadError(f"{self.label}: starts with a UTF-16 byte order mark; an Event Webhook body is UTF-8 "
                            f"(save the bytes as they were received)")
        self.file_sha256.update(chunk)
        self.file_bytes += len(chunk)
        try:
            text = self.dec.decode(chunk, final=self.eof)
        except UnicodeDecodeError:
            raise ReadError(f"{self.label}: is not valid UTF-8; an Event Webhook body is UTF-8 (save the bytes as "
                            f"they were received)") from None
        if self.first and text:
            self.first = False
            if text.startswith(_BOM):
                text, self.bom = text[1:], True
                self.at_b += 3
        self._sync(self.pos)
        if self.pos:
            self.buf = self.buf[self.pos:]
            self.pos = 0
        self.at_i = 0
        self.buf += text
        return True

    def decode(self, what: str):
        """The JSON value at the current position: (value, its text). Raises TooDeep, with the position unchanged,
        for a value nested too deeply to decode, and ReadError for text that is not valid JSON, is cut by the end of
        the file or is larger than MAX_VALUE_BYTES characters."""
        while True:
            n = len(self.buf)
            try:
                v, end = self.json.raw_decode(self.buf, self.pos)
            except RecursionError:
                raise TooDeep() from None
            except json.JSONDecodeError as e:
                if self.eof or _final(e, n):
                    cut = " (the file ends inside it)" if self.eof and not _final(e, n) else ""
                    raise ReadError(f"{self.label}: {what} is not valid JSON{cut}") from None
                self._grow(what)
                continue
            except ValueError:   # NaN, Infinity or -Infinity
                raise ReadError(f"{self.label}: {what} is not valid JSON (NaN and Infinity are not JSON)") from None
            # A number can go on in the text not read yet: '12' before '34', '1' before '.5', '1e' before '+9'.
            if type(v) is _Num and not self.eof and _NUMBER_TAIL.fullmatch(self.buf, end):
                self._grow(what)
                continue
            text = self.buf[self.pos:end]
            self.pos = end
            return v, text

    def skip_value(self, what: str) -> None:
        """Move past the object or array at the current position by its brackets and strings, without decoding it
        and without holding it."""
        depth, in_string, passed = 0, False, 0
        while True:
            m = (_STRING_MARK if in_string else _MARK).search(self.buf, self.pos)
            if m is None:
                passed += len(self.buf) - self.pos
                self.pos = len(self.buf)
                if passed > MAX_VALUE_BYTES:
                    raise ReadError(f"{self.label}: {what} is a JSON value of more than {MAX_VALUE_BYTES:,} "
                                    f"characters, which is not read")
                if not self.more():
                    raise ReadError(f"{self.label}: {what} is not valid JSON (the file ends inside it)")
                continue
            passed += m.end() - self.pos
            self.pos = m.end()
            c = m.group()
            if in_string:
                if c == "\\":
                    while self.pos >= len(self.buf):   # the escaped character is in the text not read yet
                        if not self.more():
                            raise ReadError(f"{self.label}: {what} is not valid JSON (the file ends inside it)")
                    self.pos += 1
                else:
                    in_string = False
            elif c == '"':
                in_string = True
            elif c in "[{":
                depth += 1
            else:
                depth -= 1
                if depth <= 0:
                    return

    def take(self, text: str) -> bool:
        """Move past ``text`` when it stands at the current position."""
        while len(self.buf) - self.pos < len(text) and self.more():
            pass
        if self.buf.startswith(text, self.pos):
            self.pos += len(text)
            return True
        return False


def loads(text: str):
    """One JSON value, decoded as the stream decodes the values of a file."""
    v, end = _decoder().raw_decode(text, _WS.match(text).end())
    if _WS.match(text, end).end() != len(text):
        raise ValueError("text after the JSON value")
    return v


def spaced(text: str) -> bool:
    """Whether the text of a JSON value holds white space outside its strings."""
    if _SPACE.search(text) is None:
        return False
    return _SPACE.search(_STRING.sub("", text)) is not None


# ----- records -----------------------------------------------------------------------------------------------------

class _Bad(Exception):
    pass


def _number(v) -> str:
    text = str.__str__(v)
    # Only a number with an exponent, or of more than 300 digits, can lie outside the range of a double.
    if len(text) > 300 or "e" in text or "E" in text:
        try:
            out = math.isinf(float(text))
        except (ValueError, OverflowError):
            out = True
        if out:
            raise _Bad("a number outside the range of a double")
    return text


def _canonical(v, depth: int) -> str:
    t = type(v)
    if t is str:
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise _Bad("a string with an unpaired surrogate escape") from None
        return _escape(v)
    if t is _Num:
        return _number(v)
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if depth >= MAX_DEPTH:
        raise _Bad(f"nested deeper than {MAX_DEPTH} levels")
    if t is Repeated:
        raise _Bad("a key given twice")
    if t is dict:
        out = []
        for k, x in sorted(v.items()):
            try:
                k.encode("utf-8")
            except UnicodeEncodeError:
                raise _Bad("a key with an unpaired surrogate escape") from None
            out.append(_escape(k) + ":" + _canonical(x, depth + 1))
        return "{" + ",".join(out) + "}"
    return "[" + ",".join([_canonical(x, depth + 1) for x in v]) + "]"


TOO_DEEP = f"nested deeper than {MAX_DEPTH} levels"


def stored(v) -> tuple[str | None, str | None]:
    """(canonical JSON, None) of an event: keys sorted, no white space, numbers as written; or (None, why) for one
    that cannot be stored: a key given twice, a string or key with an unpaired surrogate escape, nesting deeper than
    MAX_DEPTH, or a number outside the range of a double (the store would read it as infinity)."""
    try:
        return _canonical(v, 0), None
    except _Bad as e:
        return None, str(e)
    except RecursionError:
        return None, TOO_DEEP


# ----- request headers ---------------------------------------------------------------------------------------------

def _block(pairs: list) -> dict:
    """A header block from its (name, value) pairs: {"kept": {lower-case name: value} of the KEPT headers, "names":
    the first MAX_HEADER_NAMES names as written (cut), "total": how many headers it has, "authorization": whether
    one of them, kept in "names" or not, is Authorization, "problem": why its signature cannot be read, or None}.
    A kept header given twice with two values is a problem: which value was sent is not known. So is a signature or
    timestamp header with an unpaired surrogate escape (JSON can write one, no request holds one); in a name, in
    Content-Type and in User-Agent such an escape is kept as U+FFFD."""
    kept: dict[str, str] = {}
    names: list[str] = []
    total, auth, problem = 0, False, None
    for name, value in pairs:
        total += 1
        if not isinstance(name, str):
            problem = problem or "a header name is not text"
            continue
        low = name.strip().lower()
        auth = auth or low == "authorization"
        if len(names) < MAX_HEADER_NAMES:
            names.append(clean(utf8(name.strip()), MAX_NAME))
        if low not in KEPT:
            continue
        if not isinstance(value, str) or isinstance(value, _Num):
            problem = problem or f"the value of the {NAMES[low]} header is not text"
            continue
        value = value.strip(_HWS)
        if low in (SIGNATURE, TIMESTAMP):
            if len(value) > MAX_HEADER_VALUE:
                problem = problem or f"the {NAMES[low]} header is longer than {MAX_HEADER_VALUE:,} characters"
                continue
            if _SURROGATE.search(value):
                problem = problem or f"the {NAMES[low]} header holds an unpaired surrogate escape"
                continue
        else:
            value = utf8(value[:SHOWN_HEADER_VALUE])
        if low in kept and kept[low] != value:
            problem = problem or f"the {NAMES[low]} header is given twice with different values"
            continue
        kept[low] = value
    return {"kept": kept, "names": names, "total": total, "authorization": auth, "problem": problem}


def headers_of(v) -> dict | None:
    """The header block of a logged POST's ``headers`` value: an object of names and values (a name given twice
    counts with every value), or a list of [name, value] pairs. None when the POST holds none; a value of another
    shape is a block with a problem."""
    if v is None:
        return None
    if isinstance(v, dict):
        rep = getattr(v, "repeated", {})
        pairs = []
        for k, x in v.items():
            pairs += [(k, y) for y in rep[k]] if k in rep else [(k, x)]
        return _block(pairs)
    if isinstance(v, list) and all(isinstance(x, list) and len(x) == 2 for x in v):
        return _block([(x[0], x[1]) for x in v])
    b = _block([])
    b["problem"] = "'headers' is neither an object of names and values nor a list of [name, value] pairs"
    return b


def header_blocks(data: bytes, label) -> list[dict]:
    """The request header blocks of a headers file, one per POST body, in order. A block is a run of 'Name: value'
    lines, which can start with the request line ('POST /path HTTP/1.1'), or a JSON object of names and values;
    blocks are separated by a blank line. A block that starts with a status line ('HTTP/1.1 200 OK') holds response
    headers, and the file is refused."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise ReadError(f"{label}: starts with a UTF-16 byte order mark; a headers file is UTF-8 text")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ReadError(f"{label}: is not valid UTF-8 (byte {e.start + 1:,})") from None
    if text[:1] == _BOM:
        text = text[1:]
    blocks: list[dict] = []
    pos, n, line_no = 0, len(text), 1
    dec = _decoder()
    while True:
        m = _WS.match(text, pos)
        line_no += text.count("\n", pos, m.end())
        pos = m.end()
        if pos >= n:
            return blocks
        if text[pos] == "{":
            try:
                v, end = dec.raw_decode(text, pos)
            except RecursionError:
                raise ReadError(f"{label}: the JSON header block at line {line_no:,} is nested too deeply to read"
                                ) from None
            except ValueError:
                raise ReadError(f"{label}: the header block at line {line_no:,} starts with '{{' and is not a JSON "
                                f"object of names and values") from None
            line_no += text.count("\n", pos, end)
            pos = end
            blocks.append(headers_of(v))
            continue
        pairs: list = []
        first = True
        while pos < n:
            end = text.find("\n", pos)
            end = n if end < 0 else end
            line = text[pos:end].rstrip("\r")
            if not line.strip():
                break
            if first and _STATUS_LINE.match(line.strip()):
                # only the protocol and the status code are shown: the rest of the line is text of the file
                raise ReadError(f"{label}: line {line_no:,} is a status line ({' '.join(line.split()[:2])}), so the "
                                f"block holds response headers; the request headers of each POST are read")
            if first and ":" not in line.split(None, 1)[0] and _REQUEST_LINE.match(line.strip()):
                pass   # the request line
            elif line[0] in " \t" and pairs:
                name, value = pairs[-1]   # a folded header line continues the value before it
                pairs[-1] = (name, value + " " + line.strip())
            elif ":" in line:
                name, _, value = line.partition(":")
                pairs.append((name, value))
            else:
                # the line is not shown: a header file can hold secrets
                raise ReadError(f"{label}: line {line_no:,} is not a header line ('Name: value')")
            first = False
            pos = min(end + 1, n)
            line_no += 1
        blocks.append(_block(pairs))
