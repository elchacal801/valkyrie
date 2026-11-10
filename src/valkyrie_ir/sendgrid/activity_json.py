"""Activity exports in JSON (``--source sendgrid-activity-json``), read through the column map into sg_event.

No SendGrid document describes the JSON layout of an activity export (a support bulk export, for example), so the
file is read by its shape and its keys are mapped like CSV columns (schema.ALIASES, ``--map KEY=field``):

- a JSON array of record objects;
- JSON Lines, or record objects one after the other;
- an object that holds the array of records: its only key, or the key named with ``--records-key``.

A file whose first record ends its line is read line by line, so that a cut or broken line is one rejected record
however much of the file follows it. Otherwise the values are read one after the other. An array, and an object
that holds one, is read element by element. No value is held whole unless it is a single record, and a value larger
than MAX_VALUE_BYTES characters is refused, or rejected when it is a line.

Each record is stored as its canonical JSON (keys sorted, no white space, strings escaped again, every number as it
is written in the file). The fields are read from the stored record as DuckDB reads a top-level key, and 'verify'
derives them again the same way (ingest.verify_event_rows). When several keys of a file name one field in different
records (``email`` and ``to_email``), each record reads the first of them it holds.

The file is decoded with --encoding (UTF-8 by default; a UTF-16 file must be named with --encoding utf-16). Values
are never printed: messages name keys, lines and record numbers.
"""

import codecs
import json
import re
from pathlib import Path

from valkyrie_ir.sendgrid.schema import ALIASES, KEY_FIELDS, map_columns, normalize, shown_name

OPTIONS = ("records_key",)             # the pack intake options this source type takes
WRITES = ("sg_event", "sg_reject")     # the store tables its intake writes
INSPECT_RECORDS = 1000                 # records 'sendgrid inspect' reads the keys of
MAX_KEYS_LISTED = 1000                 # keys that are not mapped listed in case.json (the mapped ones always are)
MAX_VALUE_BYTES = 64 * 1024 * 1024     # characters of one JSON value (a record, or a line of JSON Lines)
MAX_DEPTH = 200                        # levels of objects and arrays in a record that is stored
REJECT_TEXT = 10_000                   # characters kept of a rejected record's text
NESTED_NOTE = "not mapped (its values are objects or arrays; kept verbatim in raw)"
UNREADABLE_NOTE = ("not mapped (an empty key, a key of asterisks only or a key that holds a NUL character cannot be "
                   "read by name; kept verbatim in raw)")
SHAPES = {"array": "a JSON array of records", "records": "JSON Lines, or records one after the other",
          "wrapper": "an object holding the array of records"}
LINES = "the physical line each one starts on (the first line is 1)"
ELEMENTS = "record numbers in the array (the first element is 1)"
STAGE = (("seq", "BIGINT"), ("line", "BIGINT"), ("raw", "VARCHAR"))
CATEGORY_NAMES = frozenset(ALIASES["category"])
# normalized alias -> (field, its rank among the field's aliases)
_FIELD_OF = {name: (field, rank) for field, names in ALIASES.items() for rank, name in enumerate(names)}
_TRIMMED = ("originating_ip", "outbound_ip", "api_key_id", "credential_id", "message_id", "recv_message_id", "subuser")
_BOM = "\ufeff"
_NOT_WS = re.compile(r"[^ \t\r\n]")
_NOT_EOL = re.compile(r"[^\r\n]")
_NOT_BLANK = re.compile(r"[^ \t\r]")
_FINAL_MARGIN = 16    # an error this close to the end of the text read so far can be a value that goes on
_DUP = ("DUPLICATE KEY", "a key is given twice")
# What can stand between the end of a decoded number and the end of the text read so far when the number goes on.
_NUMBER_TAILS = frozenset(("", ".", "e", "E", "e+", "e-", "E+", "E-"))


def _key_shown(name: str, position: int) -> str:
    """A key of the file as a message, the intake output and case.json show it: a key that looks like data (an
    address, an IP address, a long number, a date) as 'key N (not shown: ...)' with its position among the keys
    (privacy.shown_key). The key itself stays in the stored raw record."""
    from valkyrie_ir.sendgrid import privacy
    return privacy.shown_key(name, position)


def _key_listed(name: str, position: int) -> str:
    """A key of the file as case.json lists it: the key itself, or the placeholder of _key_shown for a key that
    looks like data."""
    from valkyrie_ir.sendgrid import privacy
    return privacy.shown_key(name, position) if privacy.key_data_reason(name) else name


class ReadError(ValueError):
    """The file cannot be read as an activity export in JSON; intake refuses it."""


class _TooDeep(Exception):
    pass


def _err():
    from valkyrie_ir.sendgrid.ingest import IntakeError
    return IntakeError


def check_options(opts: dict) -> None:
    key = opts.get("records_key")
    if key is not None and (not key or len(key) > 200):
        raise _err()("--records-key names the key of the object that holds the records (at most 200 characters)")


# ----- values ----------------------------------------------------------------------------------------------------

class _Num(str):
    """A JSON number, kept as it is written in the file (1.50, 1e400, an integer of any length)."""
    __slots__ = ()


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


_escape = json.encoder.encode_basestring   # a JSON string: control characters, '"' and '\\' escaped, nothing else


def _canonical(v, depth: int = 0) -> str:
    """The canonical JSON of a decoded value: keys sorted, no white space, numbers as written. Raises _TooDeep for
    a value nested deeper than MAX_DEPTH."""
    t = type(v)
    if t is str:
        return _escape(v)
    if t is _Num:
        return str.__str__(v)
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if depth >= MAX_DEPTH:
        raise _TooDeep()
    if t is dict:
        return "{" + ",".join([_escape(k) + ":" + _canonical(x, depth + 1) for k, x in sorted(v.items())]) + "}"
    return "[" + ",".join([_canonical(x, depth + 1) for x in v]) + "]"


def _kind(v) -> str:
    if isinstance(v, list):
        return "a JSON array"
    if isinstance(v, _Num):
        return "a JSON number"
    if isinstance(v, str):
        return "a JSON string"
    return "the JSON value " + ("null" if v is None else "true" if v is True else "false")


def _final(e: json.JSONDecodeError, n: int) -> bool:
    """Whether a decoding error in the first ``n`` characters stays an error when more text follows."""
    return e.pos + _FINAL_MARGIN < n and not e.msg.startswith("Unterminated string")


class _SingleByte:
    """Decoder for cp1252 and latin-1, as the CSV reader decodes them (ingest.decode_text)."""

    def __init__(self, encoding: str):
        self.encoding = encoding

    def decode(self, chunk: bytes, final: bool = False) -> str:
        from valkyrie_ir.sendgrid.ingest import decode_text
        return decode_text(chunk, self.encoding)


class _Reader:
    """A character stream over the file's chunks, decoded with ``encoding``, with the physical line (counted by line
    feeds) of each position. ``on_text`` receives the decoded text as it is read."""

    def __init__(self, chunks, label: str, encoding: str = "utf-8", on_text=None):
        from valkyrie_ir.sendgrid.ingest import NotUtf16, Utf16Decoder
        self.chunks, self.label, self.encoding, self.on_text = iter(chunks), label, encoding, on_text
        self.not_utf16 = NotUtf16
        if encoding in ("cp1252", "latin-1"):
            self.dec = _SingleByte(encoding)
        elif encoding == "utf-16":   # a byte order mark, or the order the first character shows
            self.dec = Utf16Decoder("strict")
        else:
            self.dec = codecs.getincrementaldecoder(encoding)("strict")
        self.buf, self.pos, self.eof, self.first = "", 0, False, True
        self.lc_i, self.lc_n = 0, 1   # the line of buf[lc_i] (positions asked for never decrease)
        self.dup = False              # the value decoded last holds an object that gives a key twice
        self.json = json.JSONDecoder(object_pairs_hook=self._pairs, parse_int=_Num, parse_float=_Num,
                                     parse_constant=_no_constant)

    def _pairs(self, pairs):
        d = dict(pairs)
        if len(d) != len(pairs):
            self.dup = True
        return d

    def more(self) -> bool:
        """Read the next chunk; text before pos is dropped (indices into buf move with pos)."""
        if self.eof:
            return False
        try:
            chunk = next(self.chunks)
        except StopIteration:
            self.eof, chunk = True, b""
        if self.first and chunk and self.encoding != "utf-16" and chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
            raise ReadError(f"{self.label} is UTF-16 encoded (it starts with a UTF-16 byte order mark); read it "
                            f"with --encoding utf-16")
        try:
            text = self.dec.decode(chunk, final=self.eof)
        except UnicodeDecodeError:
            hint = ("; if it is UTF-16 give --encoding utf-16, and if a Windows program saved it --encoding cp1252 "
                    "(or latin-1)" if self.encoding == "utf-8" else "")
            raise ReadError(f"{self.label} is not {'UTF-8' if self.encoding == 'utf-8' else 'valid ' + self.encoding}"
                            f"{hint}") from None
        except self.not_utf16 as e:   # --encoding utf-16, and the start shows no UTF-16 byte order
            raise ReadError(f"{self.label} is {e}") from None
        if self.first and text:
            self.first = False
            text = text[1:] if text.startswith(_BOM) else text
        if self.on_text is not None and text:
            self.on_text(text)
        if self.pos:
            self.line(self.pos)
            self.lc_i = 0
            self.buf = self.buf[self.pos:]
            self.pos = 0
        self.buf += text
        return True

    def line(self, i: int) -> int:
        if i > self.lc_i:
            self.lc_n += self.buf.count("\n", self.lc_i, i)
            self.lc_i = i
        return self.lc_n

    def skip_ws(self) -> bool:
        """Move to the next character that is not white space; False when the file ends first. White space is
        dropped as it is passed, a chunk at a time."""
        while True:
            m = _NOT_WS.search(self.buf, self.pos)
            if m:
                self.pos = m.start()
                return True
            self.pos = len(self.buf)
            if not self.more():
                return False

    def _grow(self, what: str) -> None:
        """Read on for a value that is not complete in the text read so far: at least as much text again, so that a
        large value is decoded a bounded number of times."""
        size = len(self.buf) - self.pos
        if size > MAX_VALUE_BYTES:
            raise ReadError(f"{self.label}: {what} is a JSON value of more than {MAX_VALUE_BYTES:,} characters, "
                            f"which is not read")
        want = max(size + 1, min(2 * size, MAX_VALUE_BYTES + 1))
        while len(self.buf) - self.pos < want and self.more():
            pass

    def decode(self, what: str):
        """The JSON value at the current position: (value, its text). ``dup`` says whether it gives a key twice.
        Raises ReadError when it is not valid JSON, is cut by the end of the file, is nested too deeply to read or
        is larger than MAX_VALUE_BYTES characters."""
        while True:
            n = len(self.buf)
            self.dup = False
            try:
                v, end = self.json.raw_decode(self.buf, self.pos)
            except RecursionError:
                raise ReadError(f"{self.label}: {what} is nested too deeply to read") from None
            except json.JSONDecodeError as e:
                if self.eof or _final(e, n):
                    cut = " (the file ends inside it)" if self.eof and not _final(e, n) else ""
                    raise ReadError(f"{self.label}: {what} is not valid JSON{cut}") from None
                self._grow(what)
                continue
            except ValueError:   # NaN, Infinity or -Infinity
                raise ReadError(f"{self.label}: {what} is not valid JSON (NaN and Infinity are not JSON)") from None
            if not self.eof and type(v) is _Num and self.buf[end:n] in _NUMBER_TAILS:
                # a number can go on in the text not read yet: more digits, or a fraction or exponent of which
                # only the '.', the 'e' or its sign is in the text read so far
                self._grow(what)
                continue
            text = self.buf[self.pos:end]
            self.pos = end
            return v, text

    def rest_of_line_blank(self) -> bool:
        """Whether only spaces, tabs and carriage returns stand between the current position and the end of its
        line (or of the file). The position is not moved past a character that is not one of those."""
        while True:
            m = _NOT_BLANK.search(self.buf, self.pos)
            if m:
                self.pos = m.start()
                return self.buf[m.start()] == "\n"
            self.pos = len(self.buf)
            if not self.more():
                return True

    def skip_empty_lines(self) -> None:
        """Move past a run of empty lines (line feeds, each alone or after carriage returns) to the start of the
        next line that holds anything else, a chunk at a time, so that a long run of them costs one search and not
        one step per line."""
        while True:
            m = _NOT_EOL.search(self.buf, self.pos)
            j = self.buf.rfind("\n", self.pos, m.start() if m else len(self.buf))
            if j >= 0:
                self.pos = j + 1
            if m or not self.more():
                return

    def read_line(self):
        """The text from the current position to the end of its line, without the line break: (text, whole), or
        None at the end of the file. A line of more than MAX_VALUE_BYTES characters is given as its first
        REJECT_TEXT characters, with ``whole`` False; the rest of it is passed without being kept."""
        done = 0   # characters after pos already searched for a line feed
        while True:
            i = self.buf.find("\n", self.pos + done)
            if i >= 0:
                whole = i - self.pos <= MAX_VALUE_BYTES
                text = self.buf[self.pos:i] if whole else self.buf[self.pos:self.pos + REJECT_TEXT]
                self.pos = i + 1
                return text, whole
            done = len(self.buf) - self.pos
            if done > MAX_VALUE_BYTES:
                break
            if not self.more():
                if done == 0:
                    return None
                whole = done <= MAX_VALUE_BYTES
                text = self.buf[self.pos:] if whole else self.buf[self.pos:self.pos + REJECT_TEXT]
                self.pos = len(self.buf)
                return text, whole
        head = self.buf[self.pos:self.pos + REJECT_TEXT]
        while True:
            self.pos = len(self.buf)
            if not self.more():
                return head, False
            i = self.buf.find("\n")
            if i >= 0:
                self.pos = i + 1
                return head, False

    def line_values(self, text: str):
        """The JSON values on one line: (value, its text, error) for each; a part that is not valid JSON is one
        error with the rest of the line."""
        i = 0
        while True:
            m = _NOT_WS.search(text, i)
            if not m:
                return
            i = m.start()
            self.dup = False
            try:
                v, end = self.json.raw_decode(text, i)
            except RecursionError:
                yield None, text[i:], ("INVALID JSON", "the line is nested too deeply to read")
                return
            except ValueError:
                yield None, text[i:], ("INVALID JSON", "the line is not valid JSON")
                return
            yield v, text[i:end], (_DUP if self.dup else None)
            i = end


def _chunks(path: Path, comp: str, label):
    from valkyrie_ir.sendgrid.ingest import _file_chunks, _gzip_chunks
    return _gzip_chunks(path, label) if comp == "gzip" else _file_chunks(path)


def _cut(r: _Reader, what: str) -> ReadError:
    return ReadError(f"{r.label}: {what} is cut: the file ends inside it")


def _array(r: _Reader, what: str, noun: str = "record"):
    """The elements of the JSON array at the current position, one by one: (number, line it starts on, value, its
    text, whether it gives a key twice). The array is never held whole."""
    r.pos += 1
    if not r.skip_ws():
        raise _cut(r, what)
    if r.buf[r.pos] == "]":
        r.pos += 1
        return
    n = 0
    while True:
        n += 1
        line = r.line(r.pos)
        v, text = r.decode(f"{noun} {n:,} of {what} (it starts on line {line:,})")
        yield n, line, v, text, r.dup
        if not r.skip_ws():
            raise _cut(r, what)
        c = r.buf[r.pos]
        r.pos += 1
        if c == "]":
            return
        if c != "," or not r.skip_ws():
            raise ReadError(f"{r.label}: {what} is not valid JSON after {noun} {n:,} (line {r.line(r.pos):,})")


def _object_items(r: _Reader, what: str):
    """Walk the JSON object at the current position key by key: (key, line of its value) is given with the position
    at the first character of the value, and the caller moves past the value before asking for the next key. The
    object is never held whole."""
    r.pos += 1
    first = True
    while True:
        if not r.skip_ws():
            raise _cut(r, what)
        c = r.buf[r.pos]
        if c == "}" and first:
            r.pos += 1
            return
        line = r.line(r.pos)
        if c != '"':
            raise ReadError(f"{r.label}: line {line:,} is not valid JSON (a key of {what} is expected)")
        key, _text = r.decode(f"line {line:,}")
        if not r.skip_ws():
            raise _cut(r, what)
        if r.buf[r.pos] != ":":
            raise ReadError(f"{r.label}: line {r.line(r.pos):,} is not valid JSON (':' is expected after a key)")
        r.pos += 1
        if not r.skip_ws():
            raise _cut(r, what)
        yield key, r.line(r.pos)
        if not r.skip_ws():
            raise _cut(r, what)
        c = r.buf[r.pos]
        r.pos += 1
        if c == "}":
            return
        if c != ",":
            raise ReadError(f"{r.label}: line {r.line(r.pos):,} is not valid JSON (',' or '}}' is expected in "
                            f"{what})")
        first = False


def _key_array(key: str) -> str:
    return f"the array under the key {key[:100]!r}"


def _shape(path: Path, comp: str, label: str, records_key: str | None, encoding: str = "utf-8") -> str:
    """How the file holds its records: 'array', 'records' or 'wrapper' (SHAPES). The first value is read key by
    key, and its arrays element by element, so an object that holds the records can be of any size. Raises
    ReadError for a file that is not one of the three, and for an object that could be either a record or the holder
    of the records."""
    chunks = _chunks(path, comp, label)
    try:
        r = _Reader(chunks, label, encoding)
        if not r.skip_ws():
            raise ReadError(f"{label}: the file is empty or holds only white space")
        c = r.buf[r.pos]
        if c == "[":
            if records_key is not None:
                raise ReadError(f"{label}: --records-key names the key of an object that holds the records; this "
                                f"file is a JSON array")
            return "array"
        if c != "{":
            raise ReadError(f"{label}: the file does not start with a JSON array or object, so it is not an "
                            f"activity export in JSON")
        keys: list[tuple[str, tuple]] = []
        for key, line in _object_items(r, "the first JSON object"):
            if r.buf[r.pos] == "[":
                objects = others = 0
                for _n, _line, v, _text, _dup in _array(r, _key_array(key)):
                    if isinstance(v, dict):
                        objects += 1
                    else:
                        others += 1
                keys.append((key, ("array", objects, others)))
            else:
                r.decode(f"line {line:,}")
                keys.append((key, ("value",)))
        more = r.skip_ws()   # whether anything follows the first object
    finally:
        chunks.close()
    arrays = [k for k, kind in keys if kind[0] == "array"]
    if records_key is not None:
        kinds = [kind for k, kind in keys if k == records_key]
        if not kinds:
            shown = (", ".join(_key_shown(k, i) for i, (k, _) in enumerate(keys[:20], 1))
                     + (" ..." if len(keys) > 20 else ""))
            raise ReadError(f"{label}: the first JSON object has no key {records_key!r} (--records-key); its keys "
                            f"are: {shown or 'none'}")
        if len(kinds) > 1:
            raise ReadError(f"{label}: the object gives the key {records_key!r} (--records-key) {len(kinds)} times, "
                            f"so which value holds the records is not known; intake reads no part of it")
        if kinds[0][0] != "array":
            raise ReadError(f"{label}: the key {records_key!r} (--records-key) does not hold an array")
        return "wrapper"
    repeated = sorted({k for k in arrays if arrays.count(k) > 1})
    if repeated:
        which = _key_shown(repeated[0], 1 + [k for k, _ in keys].index(repeated[0]))
        raise ReadError(f"{label}: the first JSON object gives the key {which!r} more than once, "
                        f"each time with an array, so which holds the records is not known; intake reads no part "
                        f"of it")
    if len(keys) == 1 and arrays:
        return "wrapper"
    holders = [k for k, kind in keys if kind[0] == "array" and kind[1] > 0]
    if holders and more:   # another value follows the first object: records one after the other (JSON Lines)
        return "records"
    if holders:
        names = [k for k, _ in keys]
        raise ReadError(
            f"{label}: the first JSON object has {len(keys):,} keys, and {len(holders):,} of them hold an array of "
            f"objects ({', '.join(_key_shown(k, 1 + names.index(k)) for k in holders[:10])}), so it can be one "
            f"record or the object "
            f"that holds the records. If an array holds the records, name its key with --records-key KEY. If the "
            f"object is one record, put it in a JSON array in a copy of the file, keep the original and its hash, "
            f"and intake the copy")
    return "records"


def _skip_value(r: _Reader, key: str, line: int) -> None:
    if r.buf[r.pos] == "[":
        for _ in _array(r, _key_array(key), "element"):
            pass
    else:
        r.decode(f"line {line:,}")


def _top_array(r: _Reader):
    r.skip_ws()
    for n, _line, v, text, dup in _array(r, "the array"):
        yield n, v, text, (_DUP if dup else None)
    if r.skip_ws():
        raise ReadError(f"{r.label}: text follows the JSON array of records (line {r.line(r.pos):,}); the file is "
                        f"not read in part")


def _wrapper(r: _Reader, records_key: str | None, out: dict):
    r.skip_ws()
    found = None
    for key, line in _object_items(r, "the object that holds the records"):
        if r.buf[r.pos] == "[" and (key == records_key if records_key is not None else True):
            if found is not None:
                raise ReadError(f"{r.label}: the object gives the key {key!r} that holds the records more than once; "
                                f"intake reads no part of it")
            found = out["key"] = key
            for n, _line, v, text, dup in _array(r, _key_array(key)):
                yield n, v, text, (_DUP if dup else None)
        else:
            _skip_value(r, key, line)
    if found is None:
        raise ReadError(f"{r.label}: the object does not hold the array of records")
    if r.skip_ws():
        raise ReadError(f"{r.label}: text follows the object that holds the records (line {r.line(r.pos):,}); the "
                        f"file is not read in part")


def _records(r: _Reader):
    """JSON Lines, or values one after the other. When the first record stands on one line and ends it, every
    later line is read on its own; otherwise the values are read one after the other."""
    if not r.skip_ws():
        return
    line = r.line(r.pos)
    v, text = r.decode(f"line {line:,}")
    dup = r.dup
    by_line = "\n" not in text and r.rest_of_line_blank()
    yield line, v, text, (_DUP if dup else None)
    if not by_line:
        while r.skip_ws():
            line = r.line(r.pos)
            v, text = r.decode(f"the JSON value that starts on line {line:,}")
            yield line, v, text, (_DUP if r.dup else None)
        return
    if r.read_line() is None:   # the rest of the first line
        return
    while True:
        r.skip_empty_lines()
        line = r.line(r.pos)
        got = r.read_line()
        if got is None:
            return
        text, whole = got
        if not whole:
            yield line, None, text, ("INVALID JSON", f"the line is longer than {MAX_VALUE_BYTES:,} characters")
            continue
        for v, part, err in r.line_values(text):
            yield line, v, part, err


def records(path: Path, comp: str, label: str, shape: str, records_key: str | None, out: dict, wrap=None,
            encoding: str = "utf-8", on_text=None):
    """The values of the file that stand where a record stands: (number, value, its text, error). The number is the
    physical line the value starts on (shape 'records') or its number in the array. ``error`` is None, or (error
    type, message) for a value that is rejected whatever it holds: a line that is not valid JSON, or a value that
    gives a key twice. ``out['key']`` is set to the key that holds the records (shape 'wrapper'). ``wrap`` wraps the
    byte chunks and ``on_text`` receives the decoded text (line statistics). Raises ReadError when reading cannot go
    on; the whole file is read otherwise."""
    it = _chunks(path, comp, label)
    try:
        r = _Reader(wrap(it) if wrap else it, label, encoding, on_text)
        if shape == "array":
            yield from _top_array(r)
        elif shape == "wrapper":
            yield from _wrapper(r, records_key, out)
        else:
            yield from _records(r)
    finally:
        it.close()


# ----- fields ----------------------------------------------------------------------------------------------------

def _read_csv_sql(path: Path, columns=None, max_line: int = 0) -> str:
    spec = ", ".join(f"'{c}': '{t}'" for c, t in (columns or STAGE))
    p = str(path).replace("'", "''")
    return (f"read_csv('{p}', header = false, columns = {{{spec}}}, delim = chr(1), quote = '', escape = '', "
            f"nullstr = '', auto_detect = false, max_line_size = {max(max_line + 1024, 2 * 1024 * 1024)})")


def _lit(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def key_sql(key: str) -> str:
    """The text of top-level key ``key`` of ``raw``: a string as it is, a number as DuckDB writes it, an object or
    array as its JSON text, NULL for a JSON null or a record without the key."""
    from valkyrie_ir.sendgrid.ingest import json_key_path
    return f"json_extract_string(raw, {_lit(json_key_path(key))})"


def category_sql(key: str, text: str | None = None) -> str:
    """Categories as the canonical text of a JSON array: an array as it is (compact), a single string s as ["s"];
    any other value NULL (it stays in raw). ``text`` is the key's text when the caller has it already."""
    from valkyrie_ir.sendgrid.ingest import json_key_path
    p = _lit(json_key_path(key))
    return (f"(CASE json_type(raw, {p}) WHEN 'ARRAY' THEN CAST(json_extract(raw, {p}) AS VARCHAR) "
            f"WHEN 'VARCHAR' THEN CAST(to_json([{text or key_sql(key)}]) AS VARCHAR) END)")


def first_held(exprs: list[str]) -> str:
    """The first of ``exprs`` that is not NULL (the record holds the key, even empty): how a field named by several
    keys of a file is read in each record."""
    if len(exprs) == 1:
        return exprs[0]
    return "coalesce(" + ", ".join(exprs) + ")"


def one_sql(field: str, key: str, text: str | None = None) -> str:
    """Field ``field`` as intake reads it from key ``key`` of ``raw``; ``text`` is the key's text when the caller
    has it already (intake and 'verify' read every key of a record in one call)."""
    e = text or key_sql(key)
    if field == "category":
        return category_sql(key, e)
    if field in ("event", "email"):
        return f"lower(trim({e}))"
    if field in _TRIMMED:
        return f"trim({e})"
    return e


def _readable(key: str) -> bool:
    from valkyrie_ir.sendgrid.ingest import key_readable
    return key_readable(key)


def mapping(keys: dict[str, bool], overrides: dict[str, str]):
    """(mapping, notes, duplicates, alternates) for the keys of a file (key -> whether its values are ever objects or
    arrays), as schema.map_columns gives them for CSV columns. A key that is not mapped but whose normalized name is
    another alias of a field mapped by name (not with --map) is an alternate of that field: alternates[field] lists
    them in the order of schema.ALIASES, then of the file, and a record reads the field from the first of the keys
    that it holds."""
    from valkyrie_ir.sendgrid import privacy
    data = [i for i, k in enumerate(keys, 1) if k in overrides and overrides[k] != "-" and privacy.key_data_reason(k)]
    if data:
        raise ValueError(f"--map names a key that looks like data and not like a name (key "
                         f"{', '.join(map(str, data))} of the file: {privacy.key_data_reason(list(keys)[data[0] - 1])}"
                         f"); such a key is kept in the raw record and not mapped")
    bad = [k for k in overrides if not _readable(k)]
    if bad:
        raise ValueError(f"--map names keys that cannot be read by name (an empty key, a key of asterisks only or a "
                         f"key that holds a NUL character): {[shown_name(k) for k in bad]}")
    blocked = {k: "-" for k, nested in keys.items()
               if k not in overrides and (not _readable(k) or (nested and normalize(k) not in CATEGORY_NAMES))}
    m, notes, _dups = map_columns(list(keys), {**blocked, **overrides})
    for k in blocked:
        notes[k] = UNREADABLE_NOTE if not _readable(k) else NESTED_NOTE
    mapped = {k for k, _ in m.values()}
    found: dict[str, list[tuple[int, int, str]]] = {}
    for i, k in enumerate(keys):
        if k in overrides or k in blocked or k in mapped:
            continue
        hit = _FIELD_OF.get(normalize(k))
        if hit is None or hit[0] not in m or m[hit[0]][0] in overrides:
            continue
        found.setdefault(hit[0], []).append((hit[1], i, k))
    alternates = {f: [k for _r, _i, k in sorted(v)] for f, v in found.items()}
    for f, ks in alternates.items():
        for k in ks:
            notes[k] = f"mapped to {f} in records without {shown_name(m[f][0])!r}"
    alt = {k for ks in alternates.values() for k in ks}
    first: dict[str, str] = {}
    dups = []
    place = {k: i for i, k in enumerate(keys, 1)}
    for k in keys:
        if k in blocked or overrides.get(k) == "-":   # a key that is not read is not "the first" of two
            continue
        n = normalize(k)
        if not n:   # a name without an ASCII letter or digit normalizes to nothing: it repeats no other name
            continue
        if n in first and k not in alt:
            dups.append(f"{_key_listed(first[n], place[first[n]])} / {_key_listed(k, place[k])}")
        first.setdefault(n, k)
    return m, notes, dups, alternates


def field_sql(fkeys: dict[str, list[str]], jv: str = "_jv") -> tuple[str, dict[str, str]]:
    """(the expression that reads every key in ``fkeys`` from ``raw`` in one call, field -> its expression over
    that list named ``jv``)."""
    from valkyrie_ir.sendgrid.ingest import json_key_path
    read = list(dict.fromkeys(k for ks in fkeys.values() for k in ks))
    place = {k: i + 1 for i, k in enumerate(read)}
    call = f"json_extract_string(raw, [{', '.join(_lit(json_key_path(k)) for k in read)}])" if read else "NULL"
    return call, {f: first_held([one_sql(f, k, f"{jv}[{place[k]}]") for k in ks]) for f, ks in fkeys.items()}


# ----- intake ----------------------------------------------------------------------------------------------------

class _Stage:
    """Records as lines 'seq U+0001 line U+0001 canonical JSON' (canonical JSON escapes control characters, so it
    holds neither U+0001 nor a line break), read back by DuckDB in one statement."""

    def __init__(self, path: Path):
        self.path, self.max_line = path, 0
        self.f = open(path, "wb")

    def add(self, seq: int, line: int, data: bytes) -> None:
        row = b"%d\x01%d\x01%b\n" % (seq, line, data)
        self.max_line = max(self.max_line, len(row))
        self.f.write(row)

    def close(self):
        self.f.close()

    def remove(self):
        if not self.f.closed:
            self.f.close()
        self.path.unlink(missing_ok=True)


class _RejectStage(_Stage):
    """Rejected records as lines of JSON: [line, error type, message, text]. They are written as they are found, so
    a file of rejected records only is not held in memory."""

    def __init__(self, path: Path):
        super().__init__(path)
        self.n = 0

    def reject(self, line: int, err: str, msg: str, text: str) -> None:
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:   # an unpaired surrogate escape decoded by the reader
            text = ""
        row = json.dumps([line, err, msg, text], ensure_ascii=True).encode("ascii") + b"\n"
        self.max_line = max(self.max_line, len(row))
        self.f.write(row)
        self.n += 1


def staged(path, comp, label, shape, rkey, found, wrap=None, encoding: str = "utf-8", on_text=None):
    """Every value of the file that stands where a record stands, as intake takes it: (number, the record object,
    its canonical JSON in UTF-8, None) for a record that is stored when it holds a timestamp, or (number, None, None,
    (error type, message, text)) for one that is rejected whatever its keys are mapped to. Intake and 'verify' read
    the file through this one function."""
    limit = 2 * MAX_VALUE_BYTES   # bytes of one stored record
    for n, v, text, err in records(path, comp, label, shape, rkey, found, wrap, encoding, on_text):
        if err:
            yield n, None, None, (err[0], err[1], text[:REJECT_TEXT])
            continue
        if not isinstance(v, dict):
            yield n, None, None, ("NOT AN OBJECT", f"{_kind(v)}, not a record object", text[:REJECT_TEXT])
            continue
        try:
            data = _canonical(v).encode("utf-8")
        except (_TooDeep, RecursionError):
            yield n, None, None, ("INVALID JSON", "the record is nested too deeply to be stored", text[:REJECT_TEXT])
            continue
        except UnicodeEncodeError:
            yield n, None, None, ("INVALID STRING", "a string with an unpaired surrogate escape", text[:REJECT_TEXT])
            continue
        if len(data) > limit:
            yield n, None, None, ("TOO LARGE", f"the record is stored in more than {limit:,} bytes",
                                  text[:REJECT_TEXT])
            continue
        yield n, v, data, None


def _records_key(key, given) -> dict:
    """The manifest fields for the key that holds the records: the key itself, or, for a key the file gave (not
    --records-key) that looks like data, its placeholder and ``records_key_by_position``."""
    from valkyrie_ir.sendgrid import privacy
    if given is None and isinstance(key, str) and privacy.key_data_reason(key):
        return {"records_key": _key_shown(key, 1), "records_key_by_position": True}
    return {"records_key": key}


def _reject_text(text: str) -> str:
    """The text of a rejected record as it is stored ('' when it holds an unpaired surrogate escape)."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return ""
    return text


def verify_file(con, e: dict, path: Path, label: str) -> list[str]:
    """'verify' for one parsed activity export in JSON: the file is read again as intake reads it (staged), and the
    SHA-256 of each record's canonical JSON is compared, in file order, with the row_sha256 of the stored records;
    a record of the file that is not stored must be a stored reject without a timestamp, and the values intake
    rejects must be the other stored rejects (line or element number, error type and text)."""
    import hashlib
    from collections import Counter
    from valkyrie_ir.sendgrid.ingest import _compression
    eid = e["evidence_id"]
    comp = _compression(path)
    encoding = e.get("encoding") or "utf-8"
    shape = next((k for k, v in SHAPES.items() if v == e.get("json_shape")), None)
    # The key that holds the records, as recorded; one recorded by position was the object's only array.
    rkey = e.get("records_key") if shape == "wrapper" and not e.get("records_key_by_position") else None
    why = None
    try:
        now = _shape(path, comp, label, rkey, encoding)
    except (ReadError, OSError, EOFError) as x:
        now, why = None, type(x).__name__
    if now is None or (shape is not None and now != shape):
        return [f"evidence {eid}: its records cannot be compared with the file: the file no longer reads as "
                f"{e.get('json_shape') or 'an activity export in JSON'}" + (f" ({why})" if why else "")]
    cur = con.cursor()
    cur.execute("SELECT row_sha256 FROM sg_event WHERE evidence_id = ? ORDER BY ordinal", [eid])
    batch: list = []
    pos = [0]

    def stored():
        """The next stored row_sha256, or None after the last."""
        if pos[0] >= len(batch):
            batch[:] = cur.fetchmany(50_000)
            pos[0] = 0
            if not batch:
                return None
        return batch[pos[0]][0]
    no_ts: Counter = Counter()
    file_rejects: Counter = Counter()
    matched = first_bad = 0
    try:
        for n, _v, data, rej in staged(path, comp, label, now, rkey, {}, None, encoding):
            if rej:
                file_rejects[(n, rej[0], _reject_text(rej[2]))] += 1
                continue
            if stored() == hashlib.sha256(data).hexdigest():
                pos[0] += 1
                matched += 1
            else:   # not stored: a record without a timestamp, which intake rejects
                no_ts[data.decode("utf-8")[:REJECT_TEXT]] += 1
                first_bad = first_bad or matched + 1
    except (ReadError, OSError, EOFError) as x:
        return [f"evidence {eid}: its records cannot be compared with the file: reading it again stops "
                f"({type(x).__name__})"]
    left = 0
    while stored() is not None:
        left += len(batch) - pos[0]
        pos[0] = len(batch)
    cur.close()
    have_no_ts: Counter = Counter()
    have_rejects: Counter = Counter()
    for line, kind, text in con.execute("SELECT line, error_type, csv_line FROM sg_reject WHERE evidence_id = ?",
                                        [eid]).fetchall():
        if kind == "MISSING TIMESTAMP":
            have_no_ts[text] += 1
        else:
            have_rejects[(line, kind, text)] += 1
    out = []
    if left or no_ts != have_no_ts:
        out.append(f"evidence {eid}: the stored records are not the ones its file gives: {matched:,} match in file "
                   f"order, {left:,} stored record(s) match no record of the file from stored record number "
                   f"{matched + 1:,} on, and {sum((no_ts - have_no_ts).values()):,} record(s) of the file are "
                   f"neither stored nor rejected for a missing timestamp")
    if file_rejects != have_rejects:
        out.append(f"evidence {eid}: the stored rejected records are not the ones its file gives "
                   f"({sum((file_rejects - have_rejects).values()):,} of the file are not stored, "
                   f"{sum((have_rejects - file_rejects).values()):,} stored are not in the file)")
    return out


def ingest(case, con, path, comp, stats, entry, opts, label) -> dict:
    from valkyrie_ir.sendgrid.ingest import (EMAIL_DOMAIN_SQL, MSG_ROOT_SQL, URL_DOMAIN_SQL, _Lines, _ts_bound,
                                             check_tz, check_ts_format, plausible_range, ts_assumed_sql,
                                             ts_parse_sql, ts_precision_sql)
    IntakeError = _err()
    eid, sha = entry["evidence_id"], entry["sha256"]
    rkey = opts.get("records_key")
    encoding = opts.get("encoding") or "utf-8"
    tz = check_tz(con, opts.get("assume_tz") or "UTC")
    fmt = check_ts_format(con, opts.get("ts_format"))
    bounds = plausible_range()
    try:
        shape = _shape(path, comp, label, rkey, encoding)
    except ReadError as e:
        raise IntakeError(f"{e}; nothing was stored") from None
    except (OSError, EOFError) as e:
        raise IntakeError(f"{label}: cannot read ({e}); nothing was stored") from None
    work = Path(opts["_work_dir"])
    work.mkdir(parents=True, exist_ok=True)
    stage = rstage = stage_path = rstage_path = None
    keys: dict[str, bool] = {}
    seq = 0
    # Line statistics over the bytes; over the decoded text for UTF-16, where a byte 0x0A is not always a line feed.
    utf16 = encoding == "utf-16"
    lines = _Lines(text=utf16)
    found: dict = {}

    def counted(it):
        for c in it:
            lines.feed(c)
            yield c
    try:
        # Inside the try: an interruption between the two files leaves neither behind.
        stage_path = case.guard_output(work / f"activity-json-{eid}.csv")
        rstage_path = case.guard_output(work / f"activity-json-{eid}-rejects.csv")
        stage = _Stage(stage_path)
        rstage = _RejectStage(rstage_path)
        try:
            for n, v, data, rej in staged(path, comp, label, shape, rkey, found, None if utf16 else counted,
                                          encoding, lines.feed if utf16 else None):
                if rej:
                    rstage.reject(n, *rej)
                    continue
                for k, x in v.items():
                    if isinstance(x, (dict, list)):
                        keys[k] = True
                    elif k not in keys:
                        keys[k] = False
                seq += 1
                stage.add(seq, n, data)
        except ReadError as e:
            raise IntakeError(f"{e}; nothing was stored") from None
        except (OSError, EOFError) as e:
            raise IntakeError(f"{label}: cannot read ({e}); nothing was stored") from None
        stage.close()
        rstage.close()
        if "_columns_seen" in opts:
            opts["_columns_seen"].update(keys)
        overrides = opts.get("overrides") or {}
        if opts.get("map_lenient"):   # zip members: a --map applies to the members that have the key
            overrides = {c: f for c, f in overrides.items() if c in keys}
        unknown = [c for c in overrides if c not in keys]
        if unknown:
            raise IntakeError(f"{label}: --map names keys that no record has: {[shown_name(c) for c in unknown]}")
        try:
            mp, notes, dups, alts = mapping(keys, overrides)
        except ValueError as e:
            raise IntakeError(f"{label}: {e}") from None
        header = list(keys)
        if not seq:
            raise IntakeError(f"{label}: the file holds no record object ({rstage.n:,} value(s) rejected); "
                              f"nothing was stored")
        if "ts" not in mp:
            known = {n for names in ALIASES.values() for n in names}
            shown = (str([_key_shown(k, i) for i, k in enumerate(header[:MAX_KEYS_LISTED], 1)])
                     + (f" and {len(header) - MAX_KEYS_LISTED:,} more" if len(header) > MAX_KEYS_LISTED else "")
                     if any(normalize(k) in known or k in overrides for k in header) else
                     f"its {len(header):,} key(s) (none names a field this tool recognizes; 'valkyrie-ir sendgrid "
                     f"inspect FILE' lists them)")
            raise IntakeError(f"{label}: no timestamp key found among {shown}; name it with --map KEY=ts")
        fkeys = {f: [mp[f][0]] + alts.get(f, []) for f in mp}
        fields = [f for f in ALIASES if f != "ts"]
        jv, ex = field_sql(fkeys)
        tsr = ex["ts"]
        src = (f"SELECT seq, line, raw, {jv} AS _jv FROM (SELECT seq, line, CAST(raw AS JSON) AS raw "
               f"FROM {_read_csv_sql(stage.path, None, stage.max_line)})")
        inner = (f"SELECT row_number() OVER (ORDER BY seq) AS ord, raw, {tsr} AS ts_raw, "
                 + ", ".join(f"{ex.get(f, 'NULL')} AS {f}" for f in fields) + f" FROM ({src}) WHERE {tsr} IS NOT NULL")
        mid = f"SELECT s.*, {_ts_bound(ts_parse_sql('s.ts_raw', tz, fmt), bounds)} AS ts_utc FROM ({inner}) s"
        select = f"""
            SELECT {eid}, s.ord, sha256({_lit(sha + ':')} || CAST(s.ord AS VARCHAR)), sha256(CAST(s.raw AS VARCHAR)),
                   s.ts_raw, s.ts_utc, {ts_precision_sql('s.ts_raw', 's.ts_utc', fmt)},
                   {ts_assumed_sql('s.ts_raw', 's.ts_utc', fmt)}, s.event, s.message_id,
                   {MSG_ROOT_SQL.format(m='s.message_id')},
                   s.recv_message_id, s.api_key_id, s.credential_id, s.email,
                   {EMAIL_DOMAIN_SQL.format(e='s.email')},
                   s.from_addr, s.subject, s.originating_ip, s.outbound_ip, s.outbound_ip_type, s.reason, s.url,
                   {URL_DOMAIN_SQL.format(u='s.url')}, s.mx, s.attempt, s.asm_group_id, s.template_id, s.category,
                   s.subuser, s.user_agent, s.raw
            FROM ({mid}) s"""
        rejects = (f"SELECT {eid}, line, NULL, NULL, 'MISSING TIMESTAMP', {_lit('no value for the timestamp key')}, "
                   f"left(CAST(raw AS VARCHAR), {REJECT_TEXT}) FROM ({src}) WHERE {tsr} IS NULL")
        if rstage.n:
            rj = _read_csv_sql(rstage.path, [("j", "VARCHAR")], rstage.max_line)
            rejects += (f" UNION ALL SELECT {eid}, CAST(j ->> '$[0]' AS BIGINT), NULL, NULL, j ->> '$[1]', "
                        f"j ->> '$[2]', j ->> '$[3]' FROM (SELECT CAST(j AS JSON) AS j FROM {rj})")
        con.execute("BEGIN TRANSACTION")
        try:
            # One INSERT per table: after an INSERT from read_csv that adds no row, DuckDB 1.5 does not show this
            # connection the rows of a second one into the same table in the same transaction once they fill a row
            # group (122,880 rows), so the counts below would miss them.
            ev_n = con.execute(f"INSERT INTO sg_event {select}").fetchone()[0]
            rj_n = con.execute(f"INSERT INTO sg_reject {rejects}").fetchone()[0]
            parsed, rejected = con.execute("""SELECT (SELECT count(*) FROM sg_event WHERE evidence_id = ?),
                                                     (SELECT count(*) FROM sg_reject WHERE evidence_id = ?)""",
                                           [eid, eid]).fetchone()
            # The manifest's counts come from the store: they must account for every record and reject read.
            if (parsed, rejected) != (ev_n, rj_n) or parsed + rejected != seq + rstage.n:
                raise IntakeError(
                    f"{label}: {seq:,} record object(s) and {rstage.n:,} rejected record(s) were read, but the "
                    f"evidence store holds {parsed:,} record(s) and {rejected:,} rejected record(s) of this file "
                    f"(a record without a timestamp is rejected; the inserts reported {ev_n:,} and {rj_n:,}); "
                    f"nothing was stored")
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
    finally:
        for st in (stage, rstage):
            if st is not None:
                st.remove()
        # An interruption while a stage file is being opened leaves the file without its object.
        for sp in (stage_path, rstage_path):
            if sp is not None:
                sp.unlink(missing_ok=True)
    unset, implausible, lo, hi = con.execute(
        f"""SELECT count(*) FILTER (WHERE ts_utc IS NULL),
                   count(*) FILTER (WHERE ts_utc IS NULL AND ({ts_parse_sql('ts_raw', tz, fmt)}) IS NOT NULL),
                   strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%S.%fZ'), strftime(max(ts_utc), '%Y-%m-%dT%H:%M:%S.%fZ')
            FROM sg_event WHERE evidence_id = ?""", [eid]).fetchone()
    conflicts = _conflicts(con, eid, {f: ks for f, ks in fkeys.items() if len(ks) > 1})
    ls = lines.result()
    by_lines = shape == "records"
    important = {k for ks in fkeys.values() for k in ks} | set(overrides)
    listed, others = [], 0
    for k in header:
        if k in important or others < MAX_KEYS_LISTED:
            listed.append(k)
            others += k not in important
    pos = {k: i for i, k in enumerate(listed)}
    # Keys as case.json and the intake output show them: one that looks like data (a recipient address used as a key,
    # for example) as a placeholder with its position among the keys of the file. The mapped keys are names.
    place = {k: i for i, k in enumerate(header, 1)}
    shown = {k: _key_listed(k, place[k]) for k in listed}
    hidden = sum(1 for k in listed if shown[k] != k)
    return {
        "json_shape": SHAPES[shape],
        **(_records_key(found.get("key"), rkey) if shape == "wrapper" else {}),
        "assume_tz": tz,
        "ts_format": fmt,
        "encoding": encoding,
        "header": [shown[k] for k in listed],
        **({"keys_not_listed": len(header) - len(listed)} if len(listed) < len(header) else {}),
        **({"keys_shown_by_position": hidden} if hidden else {}),
        "column_map": {f: k for f, (k, _) in mp.items()},
        "column_positions": {f: pos[k] for f, (k, _) in mp.items()},
        **({"column_alternates": alts} if alts else {}),
        **({"alias_conflicts": conflicts} if conflicts else {}),
        "column_notes": {shown[k]: notes[k] for k in listed},
        "duplicate_header_names": dups,
        "fields_not_in_export": sorted(f for f in ALIASES if f not in mp),
        "key_fields_not_in_export": [f for f in KEY_FIELDS if f not in mp],
        "records_parsed": parsed,
        "records_rejected": rejected,
        "records_rejected_invalid_encoding": 0,
        "reject_line_numbers": LINES if by_lines else ELEMENTS,
        "lines_unaccounted": 0,
        "records_upper_bound": parsed + rejected,
        "line_accounting": {"physical_lines": ls["lines"], "blank_lines": ls["blank_lines"], "records": parsed,
                            "rejected_records": rejected,
                            "basis": ("JSON values read one by one: every line is part of a record, a rejected "
                                      "line or blank" if by_lines else
                                      "records counted in the array; the lines describe the file")},
        "line_stats": {k: ls[k] for k in ("lines", "line_breaks", "line_mode", "blank_lines", "final_newline")},
        "ts_unparsed": unset - implausible,
        "ts_implausible": implausible,
        "ts_plausible_range": {"from_utc": f"{bounds[0]:%Y-%m-%dT%H:%M:%SZ}",
                               "to_utc": f"{bounds[1]:%Y-%m-%dT%H:%M:%SZ}"},
        "ts_min_utc": lo,
        "ts_max_utc": hi,
    }


def _conflicts(con, eid: int, fkeys: dict[str, list[str]]) -> dict[str, int]:
    """Per field read from several keys: the stored records that hold two or more of those keys with different values
    (an empty one included). Each such record reads the field from the first of the keys that it holds."""
    from valkyrie_ir.sendgrid.ingest import json_key_path
    out = {}
    for f, ks in sorted(fkeys.items()):
        paths = ", ".join(_lit(json_key_path(k)) for k in ks)
        n = con.execute(f"""SELECT count(*) FROM (
                                SELECT list_distinct(list_filter(json_extract_string(raw, [{paths}]),
                                                                 x -> x IS NOT NULL)) AS v
                                FROM sg_event WHERE evidence_id = ?) WHERE len(v) > 1""", [eid]).fetchone()[0]
        if n:
            out[f] = n
    return out


def inspect(path, overrides: dict, records_key: str | None = None,
            encoding: str = "utf-8") -> tuple[list[str], int, str | None]:
    """Lines that 'sendgrid inspect' prints for a JSON export (keys and how they map; values are not shown), its exit
    code (1 when no timestamp key is recognized, 3 when reading stopped at an error that makes intake refuse the
    file) and that error."""
    from valkyrie_ir.case import CaseError
    from valkyrie_ir.sendgrid.ingest import IntakeError, _compression
    p = Path(path)
    comp = _compression(p)
    label = str(p)
    if records_key is not None and (not records_key or len(records_key) > 200):
        raise CaseError("--records-key names the key of the object that holds the records (at most 200 characters)")
    try:
        shape = _shape(p, comp, label, records_key, encoding)
    except ReadError as e:
        raise CaseError(str(e)) from None
    keys: dict[str, bool] = {}
    n = 0
    stopped = None
    found: dict = {}
    try:
        for _line, v, _t, err in records(p, comp, label, shape, records_key, found, encoding=encoding):
            if err or not isinstance(v, dict):
                continue
            n += 1
            for k, x in v.items():
                keys[k] = keys.get(k, False) or isinstance(x, (dict, list))
            if n >= INSPECT_RECORDS:
                break
    except (ReadError, IntakeError) as e:
        if not keys:
            raise CaseError(str(e)) from None
        stopped = str(e)
    unknown = [c for c in overrides if c not in keys]
    if unknown:
        raise CaseError(f"--map names keys that the first {n:,} record(s) do not have: "
                        f"{[shown_name(c) for c in unknown]}")
    try:
        mp, notes, dups, _alts = mapping(keys, overrides)
    except ValueError as e:
        raise CaseError(str(e)) from None
    where = f" under {found['key']!r}" if shape == "wrapper" and found.get("key") is not None else ""
    out = [f"{p}  ({comp if comp != 'none' else 'uncompressed'}; {SHAPES[shape]}{where}; the keys of the first "
           f"{n:,} record(s); values are not shown)"]
    out += [f"  {(repr(k) if _key_shown(k, i) == shown_name(k) else _key_shown(k, i)):40} {notes[k]}"
            for i, k in enumerate(keys, 1)]
    if dups:
        out.append(f"Keys that normalize to the same name: {', '.join(shown_name(d) for d in dups)} (the first is "
                   f"used)")
    out.append(f"Fields not found: {', '.join(f for f in ALIASES if f not in mp) or 'none'}")
    if stopped:
        out.append(f"Reading stopped at an error after {n:,} record(s); intake refuses the file:")
        return out, 3, stopped
    if "ts" not in mp:
        out.append("No timestamp key was recognized; pass --map KEY=ts to intake.")
        return out, 1, None
    return out, 0, None
