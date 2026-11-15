"""Bounded JSON and JSON Lines reading for the evidence readers of the Microsoft 365 packs, with line numbers and no
silent skips.

- parse_value(text) reads one JSON value strictly: a key given twice in one object, ``NaN``, ``Infinity`` and
  ``-Infinity``, a number too large to be a finite value (``1e400``, which ``float`` reads as infinity), nesting
  deeper than MAX_DEPTH, a string with an unpaired surrogate escape and text after the value are errors (JsonError,
  with its kind in ERROR_KINDS), as is an integer of more than MAX_INT_DIGITS digits (kind ``integer_too_long``:
  Python refuses to convert one past its own limit, 4,300 digits by default, so the limit is this module's on every
  interpreter) and anything ``json`` refuses. A message names the line and column, never the text.
- read_document(text) reads a file that holds one JSON value: an array gives its elements as records, each with the
  line it starts on; any other value is one record on line 1. An array element that does not parse refuses the
  whole document (DocumentError): where one element ends inside a damaged array cannot be known, so no element
  after it is read and none is dropped quietly.
- read_lines(lines) reads JSON Lines: every line that is not blank is one record. A line that does not parse is a
  rejected record (Reject: its line, kind and message), counted and returned in file order with the records; blank
  lines are counted.

Sizes are bounded: a document of more than MAX_DOCUMENT_CHARS characters and a line of more than MAX_LINE_CHARS are
refused, and records beyond ``max_records`` stop the read with an error instead of being cut off. Pure Python,
standard library only.
"""

import json
import math
from dataclasses import dataclass, field

MAX_DEPTH = 200
MAX_DOCUMENT_CHARS = 1024 ** 3
MAX_LINE_CHARS = 64 * 1024 ** 2
MAX_RECORDS = 50_000_000
MAX_INT_DIGITS = 4300
ERROR_KINDS = ("syntax", "duplicate_key", "non_finite_number", "too_deep", "trailing_text", "too_long",
               "unpaired_surrogate", "integer_too_long")


class JsonError(ValueError):
    """One value that does not parse: ``kind`` (ERROR_KINDS), ``line`` and ``column`` (1-based, within the text
    given), and a message that never shows the text."""

    def __init__(self, kind: str, message: str, line: int = 1, column: int = 1):
        super().__init__(message)
        self.kind, self.line, self.column = kind, line, column


class DocumentError(ValueError):
    """A document that cannot be read as a whole."""


@dataclass(frozen=True)
class Record:
    line: int        # the physical line the value starts on (1-based)
    index: int       # its position among the records of the file, from 1
    value: object


@dataclass(frozen=True)
class Reject:
    line: int
    kind: str
    message: str


@dataclass
class Result:
    records: list = field(default_factory=list)
    rejects: list = field(default_factory=list)
    blank_lines: int = 0
    layout: str = ""            # array | value | json_lines


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _Dup()
        out[k] = v
    return out


class _Dup(Exception):
    pass


class _NonFinite(Exception):
    pass


class _BigInt(Exception):
    pass


def _constant(name):
    raise _NonFinite()


def _int(text: str) -> int:
    """An integer literal, refused past MAX_INT_DIGITS digits (module docstring)."""
    if len(text) - (text[:1] == "-") > MAX_INT_DIGITS:
        raise _BigInt()
    try:
        return int(text)
    except ValueError:   # an interpreter whose own limit is lower
        raise _BigInt() from None


def _float(text: str) -> float:
    v = float(text)
    if not math.isfinite(v):   # an overflow such as 1e400: no finite number
        raise _NonFinite()
    return v


_DECODER = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=_constant, parse_int=_int, parse_float=_float)


def _check(value) -> str | None:
    """The error kind of a parsed value, or None: nesting past MAX_DEPTH, or a string (key or value) that holds an
    unpaired surrogate escape such as \\ud83d, which is no character and cannot be written as UTF-8."""
    stack = [(value, 1)]
    while stack:
        v, d = stack.pop()
        if isinstance(v, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in v):
                return "unpaired_surrogate"
        elif isinstance(v, (dict, list)):
            if d > MAX_DEPTH:
                return "too_deep"
            if isinstance(v, dict):
                stack.extend((k, d) for k in v)
                stack.extend((x, d + 1) for x in v.values())
            else:
                stack.extend((x, d + 1) for x in v)
    return None


_CHECK_MESSAGES = {"too_deep": f"nesting deeper than {MAX_DEPTH} levels",
                   "unpaired_surrogate": "a string holds an unpaired surrogate escape, which is no character"}


def _where(text: str, pos: int) -> tuple[int, int]:
    line = text.count("\n", 0, pos) + 1
    return line, pos - (text.rfind("\n", 0, pos) + 1) + 1


def _decode_at(text: str, pos: int):
    """The value starting at ``pos`` and the position after it; raises JsonError."""
    try:
        return _DECODER.raw_decode(text, pos)
    except _Dup:
        raise JsonError("duplicate_key", f"line {_where(text, pos)[0]}: an object gives one key twice",
                        *_where(text, pos)) from None
    except _NonFinite:
        raise JsonError("non_finite_number", f"line {_where(text, pos)[0]}: NaN, Infinity or a number too large to "
                        f"be finite is not a JSON number this reader takes", *_where(text, pos)) from None
    except _BigInt:
        raise JsonError("integer_too_long", f"line {_where(text, pos)[0]}: an integer of more than "
                        f"{MAX_INT_DIGITS:,} digits", *_where(text, pos)) from None
    except RecursionError:
        raise JsonError("too_deep", f"line {_where(text, pos)[0]}: nesting deeper than {MAX_DEPTH} levels",
                        *_where(text, pos)) from None
    except json.JSONDecodeError as e:
        raise JsonError("syntax", f"line {e.lineno} column {e.colno}: {e.msg}", e.lineno, e.colno) from None


def parse_value(text: str):
    """One JSON value, strictly (module docstring)."""
    if len(text) > MAX_LINE_CHARS:
        raise JsonError("too_long", f"the value is longer than {MAX_LINE_CHARS:,} characters")
    start = len(text) - len(text.lstrip(" \t\r\n"))
    if start == len(text):
        raise JsonError("syntax", "line 1 column 1: no value", 1, 1)
    value, end = _decode_at(text, start)
    rest = text[end:].strip(" \t\r\n")
    if rest:
        line, col = _where(text, len(text) - len(text[end:].lstrip(" \t\r\n")))
        raise JsonError("trailing_text", f"line {line} column {col}: text after the value", line, col)
    kind = _check(value)
    if kind is not None:
        raise JsonError(kind, _CHECK_MESSAGES[kind])
    return value


def read_document(text: str, *, max_records: int = MAX_RECORDS) -> Result:
    """The records of a document that holds one JSON value (module docstring). Raises DocumentError."""
    if len(text) > MAX_DOCUMENT_CHARS:
        raise DocumentError(f"the document is longer than {MAX_DOCUMENT_CHARS:,} characters")
    ws = " \t\r\n"
    i = len(text) - len(text.lstrip(ws))
    if i == len(text):
        raise DocumentError("the file holds no JSON value")
    res = Result()
    if text[i] != "[":
        try:
            res.records.append(Record(_where(text, i)[0], 1, parse_value(text)))
        except JsonError as e:
            raise DocumentError(str(e)) from None
        res.layout = "value"
        return res
    res.layout = "array"
    i += 1
    n = len(text)

    def skip(j):
        while j < n and text[j] in ws:
            j += 1
        return j
    i = skip(i)
    if i < n and text[i] == "]":
        i += 1
    else:
        while True:
            try:
                value, end = _decode_at(text, i)
            except JsonError as e:
                raise DocumentError(f"element {len(res.records) + 1} of the array: {e}; nothing after it can be "
                                    f"placed, so the document is not read") from None
            kind = _check(value)
            if kind is not None:
                raise DocumentError(f"element {len(res.records) + 1} of the array (line {_where(text, i)[0]}): "
                                    f"{_CHECK_MESSAGES[kind]}")
            if len(res.records) >= max_records:
                raise DocumentError(f"the array holds more than {max_records:,} elements")
            res.records.append(Record(_where(text, i)[0], len(res.records) + 1, value))
            j = skip(end)
            if j < n and text[j] == ",":
                i = skip(j + 1)
                continue
            if j < n and text[j] == "]":
                i = j + 1
                break
            line, col = _where(text, j)
            raise DocumentError(f"line {line} column {col}: the array is not closed after element "
                                f"{len(res.records)}")
    rest = skip(i)
    if rest < n:
        raise DocumentError(f"line {_where(text, rest)[0]}: text after the array")
    return res


def read_lines(lines, *, max_records: int = MAX_RECORDS) -> Result:
    """The records of JSON Lines (module docstring): ``lines`` yields each physical line."""
    res = Result(layout="json_lines")
    for no, line in enumerate(lines, 1):
        if not line.strip(" \t\r\n"):
            res.blank_lines += 1
            continue
        if len(res.records) + len(res.rejects) >= max_records:
            raise DocumentError(f"the file holds more than {max_records:,} records")
        try:
            value = parse_value(line)
        except JsonError as e:
            msg = str(e)
            if msg.startswith("line 1 "):
                msg = msg[len("line 1 "):]
            elif msg.startswith("line 1: "):
                msg = msg[len("line 1: "):]
            res.rejects.append(Reject(no, e.kind, msg))
            continue
        res.records.append(Record(no, len(res.records) + len(res.rejects) + 1, value))
    return res
