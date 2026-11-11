"""Intake of SendGrid exports into the case store, with per-record provenance.

Nothing here writes to an evidence file. Every file is hashed before it is parsed; every parsed record keeps its
ordinal, a record id and a hash of its verbatim field values. Records DuckDB cannot parse are stored in
``sg_reject`` with their physical line number in the file and counted.

Every physical line of a CSV export is accounted for: the header, the lines of each parsed and each rejected record
(a quoted value can span lines), and blank lines between records. A line that nothing accounts for, or a line inside
a value that looks like the start of a separate record (a timestamp in the timestamp column followed by the
delimiter, the mark of records merged by an unclosed quote), stops the intake unless the analyst accepts it.
"""

import codecs
import contextvars
import csv
import gzip
import hashlib
import io
import json
import math
import os
import re
import shutil
import stat
import tempfile
import zipfile
import zlib
from bisect import bisect_left
from datetime import datetime, timedelta, timezone
from pathlib import Path

from valkyrie_ir.audit import utc_now
from valkyrie_ir.case import Case, CaseError, _inside, raise_if_interrupted
from valkyrie_ir.sendgrid import sources
from valkyrie_ir.sendgrid.schema import ALIASES, KEY_FIELDS, header_problems, map_columns, normalize

NULLSTR = "\x01VALKYRIE_NULL\x01"   # never matches a real field, so empty fields stay '' (present but empty)
MAX_LINE_SIZE = 16 * 1024 * 1024
MAX_JSON_BYTES = 512 * 1024 * 1024
MAX_HEADER_BYTES = 1024 * 1024
REJECT_TEXT_LIMIT = 10_000          # DuckDB keeps at most this many characters of a rejected record's text
MAX_BLANK_POSITIONS = 1_000_000
MAX_EXAMPLES = 20
# The largest compression ratio (uncompressed size / compressed size) of a zip member or a gzip stream. Deflate
# cannot exceed about 1,032, so a stream above this is not an export.
MAX_RATIO = 1000
ZIP_MAX_RATIO = MAX_RATIO
ZIP_METHODS = {zipfile.ZIP_STORED: "stored", zipfile.ZIP_DEFLATED: "deflate", zipfile.ZIP_BZIP2: "bzip2",
               zipfile.ZIP_LZMA: "lzma"}
PLAUSIBLE_FROM = datetime(2009, 1, 1)      # before SendGrid sent mail
PLAUSIBLE_AHEAD = timedelta(days=2)        # tolerance after the intake time
INT64 = (-(2 ** 63), 2 ** 63)
_TZ_NAME = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")
_GLOB_CHARS = set("*?[]{}")
# --encoding name -> the encoding DuckDB's reader is given. DuckDB's latin-1 reader refuses bytes 0x80-0x9F, which
# Windows-1252 (Excel) uses for characters such as the euro sign and curly quotes, so cp1252 and latin-1 files are
# transcoded to a temporary UTF-8 working copy under analysis/valkyrie/work/ (one byte, one character, so lines and
# quotes stay where they were), parsed, and the copy is deleted. Bytes Windows-1252 leaves undefined (0x81, 0x8D,
# 0x8F, 0x90, 0x9D) keep their latin-1 code point.
ENCODINGS = {"utf-8": "utf-8", "cp1252": "utf-8", "latin-1": "utf-8", "utf-16": "utf-16"}
TRANSCODED = ("cp1252", "latin-1")
METADATA_KEYS = ("requested_start", "requested_end", "filter", "received_from", "collected_utc", "note")
PARSE_OPTION_KEYS = ("source", "delimiter", "encoding", "overrides", "ts_format", "assume_tz",
                     "accept_unaccounted_lines", "encoding_explicit")

SOURCES = sources.names()
MAX_SIDECAR_BYTES = 1024 * 1024


def _cp1252_tables() -> tuple[str, str]:
    src, dst = [], []
    for b in range(0x80, 0xA0):
        try:
            ch = bytes([b]).decode("cp1252")
        except UnicodeDecodeError:   # 0x81, 0x8D, 0x8F, 0x90, 0x9D are undefined: kept as the latin-1 code point
            continue
        src.append(chr(b))
        dst.append(ch)
    return "".join(src), "".join(dst)


CP1252_FROM, CP1252_TO = _cp1252_tables()
_CP1252 = str.maketrans(CP1252_FROM, CP1252_TO)


class IntakeError(CaseError):
    pass


class DecompressionLimit(IntakeError):
    """A gzip stream over a decompression limit (MAX_RATIO, or --max-uncompressed-gb during intake). It refuses the
    file, and the zip that holds it, rather than being recorded as a member that was not parsed."""


# The most bytes a gzip stream may decompress to: set by intake() from --max-uncompressed-gb (None elsewhere: verify
# and the report read evidence whose content its SHA-256 fixes, and only MAX_RATIO applies there).
_DECOMPRESSED_LIMIT: contextvars.ContextVar = contextvars.ContextVar("valkyrie_decompressed_limit", default=None)


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _lit(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def parse_utc(value: str | None, label: str) -> str | None:
    """Parse an ISO 8601 instant given on the command line; naive values are taken as UTC. Returns it in UTC as
    YYYY-MM-DDTHH:MM:SSZ (a four-digit year, fractions of a second dropped). A value that is not ISO 8601, or whose
    time in UTC (fractions dropped) falls outside UTC_RANGE, is refused (IntakeError): before the year 1
    (0001-01-01T00:00:00+05:00), or in the last minute of the year 9999, after which the analysis cannot name the
    minute that follows a window's last minute."""
    if value is None:
        return None
    v = value.strip()
    if v.endswith(("Z", "z")):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        raise IntakeError(f"{label}: {value!r} is not an ISO 8601 date-time (e.g. 2026-10-07T14:00:00Z)") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    out_of_range = IntakeError(f"{label}: {value!r} is outside the range of times valkyrie-ir handles "
                               f"({UTC_RANGE[0]} to {UTC_RANGE[1]} in UTC)")
    try:
        dt = dt.astimezone(timezone.utc)
    except OverflowError:
        raise out_of_range from None
    out = f"{dt.year:04d}-{dt:%m-%dT%H:%M:%S}Z"
    if out > UTC_RANGE[1]:
        raise out_of_range
    return out


# The times parse_utc accepts, in UTC (both included).
UTC_RANGE = ("0001-01-01T00:00:00Z", "9999-12-31T23:59:00Z")


def plausible_range(now: datetime | None = None) -> tuple[datetime, datetime]:
    """Timestamps outside [2009-01-01, intake time + 2 days) are implausible for SendGrid activity."""
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None)
    return PLAUSIBLE_FROM, now + PLAUSIBLE_AHEAD


# ----- byte-level scans ------------------------------------------------------------------------------------------

class _Lines:
    """Line-break statistics over a stream of chunks (bytes, or str for decoded UTF-16).

    Counts line feeds and carriage returns, and blank lines (with their physical line numbers) for both line-ending
    conventions at once: in LF mode a blank line is empty or a lone CR (from CRLF), in CR mode it is empty.
    """

    def __init__(self, text: bool):
        self.NL, self.CR = ("\n", "\r") if text else (b"\n", b"\r")
        self.tail = "" if text else b""
        self.last = self.tail
        self.nl = self.cr = self.size = 0
        self.blank = {"lf": 0, "cr": 0}
        self.positions: dict[str, list[int]] = {"lf": [], "cr": []}
        self.truncated = {"lf": False, "cr": False}

    def feed(self, chunk) -> None:
        if not chunk:
            return
        nl, cr = self.NL, self.CR
        joined = self.tail + chunk
        t = len(self.tail)
        n_nl, n_cr = chunk.count(nl), chunk.count(cr)
        has_cr = n_cr or cr in self.tail
        if n_nl:
            self._blanks("lf", joined, t, (nl + nl, nl + cr + nl) if has_cr else (nl + nl,), nl,
                         self.nl - self.tail.count(nl))
        if n_cr:
            self._blanks("cr", joined, t, (cr + cr,), cr, self.cr - self.tail.count(cr))
        self.nl += n_nl
        self.cr += n_cr
        self.size += len(chunk)
        self.tail = joined[-2:]
        self.last = chunk[-1:]

    def _blanks(self, mode: str, joined, t: int, patterns, term, base: int) -> None:
        hits = []
        for pat in patterns:
            if pat not in joined:   # 'in' is several times faster than find() on large buffers
                continue
            i = joined.find(pat)
            while i != -1:
                if i + len(pat) > t:          # matches wholly inside the carried tail were counted already
                    hits.append(i)
                i = joined.find(pat, i + 1)   # overlapping: three line breaks hold two blank lines
        if not hits:
            return
        hits.sort()
        prev, count = 0, base
        pos = self.positions[mode]
        for i in hits:
            count += joined.count(term, prev, i + 1)
            prev = i + 1
            self.blank[mode] += 1
            if len(pos) < MAX_BLANK_POSITIONS:
                pos.append(count + 1)
            else:
                self.truncated[mode] = True

    def result(self) -> dict:
        mode = "lf" if self.nl else ("cr" if self.cr else "none")
        terminators = self.nl if mode == "lf" else self.cr
        terminated = self.last in (self.NL, self.CR)
        return {"lines": terminators + (0 if terminated or self.size == 0 else 1), "line_breaks": terminators,
                "line_mode": mode, "blank_lines": self.blank.get(mode, 0), "final_newline": terminated,
                "_blank_positions": self.positions.get(mode, []),
                "_blank_positions_complete": not self.truncated.get(mode, False)}


def _scan(chunks) -> dict:
    """SHA-256, size and line-break statistics over a byte stream."""
    h = hashlib.sha256()
    lines = _Lines(text=False)
    for chunk in chunks:
        h.update(chunk)
        lines.feed(chunk)
    return dict(lines.result(), sha256=h.hexdigest(), size=lines.size)


def _line_scan(units, text: bool) -> dict:
    lines = _Lines(text=text)
    for u in units:
        lines.feed(u)
    return lines.result()


def _decoded(chunks, encoding: str):
    dec = Utf16Decoder("replace") if encoding == "utf-16" else codecs.getincrementaldecoder(encoding)(errors="replace")
    for c in chunks:
        t = dec.decode(c)
        if t:
            yield t
    t = dec.decode(b"", final=True)
    if t:
        yield t


def _file_chunks(path: Path):
    with open(path, "rb") as f:
        yield from iter(lambda: f.read(1 << 20), b"")


def _gzip_chunks(path: Path, label=None):
    """The decompressed bytes of a gzip file, in chunks of up to 1 MiB. A stream that decompresses to more than
    MAX_RATIO times the size of the file, or (during intake) to more than --max-uncompressed-gb, raises
    DecompressionLimit before the chunk that crosses the limit is given: the bytes read are never cut short."""
    limit = _DECOMPRESSED_LIMIT.get()
    name = label or path
    try:
        with open(path, "rb") as raw, gzip.GzipFile(fileobj=raw, mode="rb") as f:
            packed = os.fstat(raw.fileno()).st_size
            out = 0
            for chunk in iter(lambda: f.read(1 << 20), b""):
                out += len(chunk)
                if out > MAX_RATIO * max(packed, 1):
                    raise DecompressionLimit(
                        f"{name}: the gzip stream has a compression ratio above {MAX_RATIO} (it decompresses to more "
                        f"than {MAX_RATIO:,} times its {packed:,} bytes), so it is refused")
                if limit is not None and out > limit:
                    raise DecompressionLimit(
                        f"{name}: the gzip stream decompresses to more than {limit:,} bytes, which exceeds the limit "
                        f"(raise it with --max-uncompressed-gb)")
                yield chunk
    except (OSError, EOFError, zlib.error) as e:
        raise IntakeError(f"{name}: the gzip stream is damaged or truncated ({e})") from None


def first_character(path: Path, comp: str, label=None, encoding: str = "utf-8") -> str | None:
    """The first character of the (decompressed) file after byte order marks and white space, however much of it
    there is; None for a file that holds nothing else. Read in chunks, each dropped once skipped, so the work grows
    with the white space before that character and the memory does not. Bytes that do not decode read as U+FFFD.
    With "utf-16", a start that shows no UTF-16 byte order raises NotUtf16."""
    chunks = _gzip_chunks(path, label) if comp == "gzip" else _file_chunks(path)
    dec = Utf16Decoder("replace") if encoding == "utf-16" else codecs.getincrementaldecoder(encoding)(errors="replace")
    leading = "\ufeff \t\r\n"   # byte order marks and JSON white space
    try:
        for c in chunks:
            t = dec.decode(c).lstrip(leading)
            if t:
                return t[0]
        t = dec.decode(b"", final=True).lstrip(leading)
        return t[0] if t else None
    except OSError as e:
        raise IntakeError(f"{label or path}: cannot read ({e})") from None
    finally:
        chunks.close()


def _compression(path: Path) -> str:
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
    except OSError as e:
        raise IntakeError(f"cannot read {path}: {e}") from None
    if magic[:2] == b"\x1f\x8b":
        return "gzip"
    if magic == b"PK\x03\x04":
        return "zip"
    return "none"


def _head_bytes(path: Path, compression: str, n: int, label=None) -> bytes:
    try:
        if compression == "gzip":
            with gzip.open(path, "rb") as f:
                return f.read(n)
        with open(path, "rb") as f:
            return f.read(n)
    except (OSError, EOFError, zlib.error) as e:
        raise IntakeError(f"{label or path}: cannot read the start of the file ({e})") from None


def decode_text(raw: bytes, encoding: str) -> str:
    """Decode bytes the way intake reads the file (cp1252 as latin-1 plus the Windows-1252 translation)."""
    if encoding == "cp1252":
        return raw.decode("latin-1").translate(_CP1252)
    return raw.decode(encoding)


class NotUtf16(ValueError):
    """--encoding utf-16 was given for bytes that do not show a UTF-16 byte order (see Utf16Decoder)."""


NOT_UTF16 = ("not UTF-16: it has no UTF-16 byte order mark, and its first two bytes do not show a byte order (a JSON "
             "text or an export header starts with an ASCII character, which UTF-16 writes as one zero byte and one "
             "nonzero byte), so it is not read in a guessed order; if it is UTF-8, intake it without --encoding "
             "utf-16")


class Utf16Decoder:
    """Incremental decoder for --encoding utf-16. A byte order mark sets the order and is dropped. Without one, the
    order is read from the first character, which is ASCII in every JSON text and every export header: the bytes
    ``xx 00`` are little-endian and ``00 xx`` big-endian (the detection of RFC 4627, section 3). Any other start
    raises NotUtf16. (Python's own UTF-16 incremental decoder raises a bare UnicodeError for a stream without a
    byte order mark, whatever ``errors`` says.) ``order`` is set once the order is known."""

    def __init__(self, errors: str = "strict"):
        self.errors, self.head, self.dec, self.order = errors, b"", None, None

    def decode(self, data: bytes, final: bool = False) -> str:
        if self.dec is None:
            self.head += data
            if len(self.head) < 2 and not final:
                return ""
            data, self.head = self.head, b""
            if data.startswith((b"\xff\xfe", b"\xfe\xff")):
                self.order, data = ("little-endian" if data[0] == 0xFF else "big-endian"), data[2:]
            elif len(data) >= 2 and (data[0] == 0) == (data[1] == 0):
                raise NotUtf16(NOT_UTF16)
            else:   # (fewer than two bytes in all: decoding them reports the truncation)
                self.order = "big-endian" if len(data) >= 2 and data[0] == 0 else "little-endian"
            codec = "utf-16-le" if self.order == "little-endian" else "utf-16-be"
            self.dec = codecs.getincrementaldecoder(codec)(self.errors)
        return self.dec.decode(data, final)


def _transcode(path: Path, comp: str, encoding: str, work_dir: Path, label) -> Path:
    """A temporary UTF-8 copy of a single-byte-encoded CSV (see ENCODINGS); the caller deletes it."""
    work_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="transcoded-", suffix=".csv", dir=work_dir)
    try:
        with os.fdopen(fd, "wb") as out:
            for chunk in (_gzip_chunks(path, label) if comp == "gzip" else _file_chunks(path)):
                out.write(decode_text(chunk, encoding).encode("utf-8"))
    except BaseException:
        os.unlink(tmp)
        raise
    return Path(tmp)


def read_header(path: Path, compression: str, delimiter: str, encoding: str = "utf-8",
                label=None) -> tuple[list[str], int]:
    """The header cells and the number of line breaks inside them. Only the first record is decoded."""
    label = label or path
    raw = _head_bytes(path, compression, MAX_HEADER_BYTES, label)
    if not raw:
        raise IntakeError(f"{label}: the file is empty")
    if raw.startswith(b"\xfe\xff") or (encoding == "utf-16" and len(raw) > 1 and raw[0] == 0 and raw[1] != 0):
        raise IntakeError(f"{label}: UTF-16 big-endian, which the CSV reader cannot read (it reads little-endian "
                          f"UTF-16 only). Convert a copy to UTF-8 (for example iconv -f UTF-16BE -t UTF-8), keep "
                          f"the original and its hash, and intake the copy; nothing was stored.")
    if raw.startswith(b"\xff\xfe") and encoding != "utf-16":
        raise IntakeError(f"{label}: UTF-16 encoded; intake it with --encoding utf-16")
    if encoding == "utf-16":
        try:
            text = Utf16Decoder("replace").decode(raw[: len(raw) - len(raw) % 2], final=True)
        except NotUtf16 as e:
            raise IntakeError(f"{label}: {e}") from None
    else:
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        in_quote, end = False, None
        for i, b in enumerate(raw):
            if b == 0x22:
                in_quote = not in_quote
            elif b in (0x0A, 0x0D) and not in_quote:
                end = i
                break
        head = raw if end is None else raw[:end]
        try:
            text = decode_text(head, encoding)
        except UnicodeDecodeError as e:
            raise IntakeError(f"{label}: the header line is not valid {encoding} (byte {e.start} of the line). If "
                              f"Excel or another Windows program re-saved the file, intake it with --encoding "
                              f"cp1252 (or latin-1).") from None
    try:
        header = next(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter))
    except StopIteration:
        raise IntakeError(f"{label}: the file is empty") from None
    except csv.Error as e:
        raise IntakeError(f"{label}: cannot read the CSV header ({e})") from None
    if not header or all(not h.strip() for h in header):
        raise IntakeError(f"{label}: no header row")
    return header, sum(h.count("\n") for h in header)


def check_tz(con, tz: str) -> str:
    if tz.upper() == "UTC":
        return "UTC"
    if not _TZ_NAME.match(tz):
        raise IntakeError(f"--assume-tz {tz!r} is not a time zone name")
    try:
        con.execute(f"SELECT CAST(timezone({_lit(tz)}, TIMESTAMP '2000-01-01 00:00:00') AS VARCHAR)").fetchone()
    except Exception as e:
        raise_if_interrupted(e)
        raise IntakeError(f"--assume-tz {tz!r} is not usable: {e}") from None
    return tz


def check_ts_format(con, fmt: str | None) -> str | None:
    if not fmt:
        return None
    try:
        con.execute("SELECT try_strptime('2000-01-01', ?) IS NULL", [fmt]).fetchone()
    except Exception as e:
        raise_if_interrupted(e)
        raise IntakeError(f"--ts-format {fmt!r} is not a valid strptime format: {e}") from None
    return fmt


def _fmt_zoned(fmt: str) -> bool:
    return "%z" in fmt or "%Z" in fmt


def _fmt_precision(fmt: str) -> str:
    if any(x in fmt for x in ("%f", "%g", "%n")):
        return "subsecond"
    if "%S" in fmt:
        return "s"
    if "%M" in fmt:
        return "minute"
    if "%H" in fmt or "%I" in fmt:
        return "hour"
    return "day"


def _ts_tests(col: str) -> dict:
    s = f"trim({col})"
    return {
        "s": s,
        "sec": f"regexp_full_match({s}, '[0-9]{{10}}')",
        "ms": f"regexp_full_match({s}, '[0-9]{{13}}')",
        "frac": f"regexp_full_match({s}, '[0-9]{{10}}\\.[0-9]{{1,9}}')",
        "compact": f"regexp_full_match({s}, '[0-9]{{14}}')",
        "off": (f"regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}(:[0-9]{{2}}([.,][0-9]+)?)?"
                f"\\s*([Zz]|[+-][0-9]{{2}}(:?[0-9]{{2}})?|\\s(UTC|GMT|UT|utc|gmt))$')"),
        "zone_word": f"regexp_matches({s}, '\\s[A-Za-z][A-Za-z_/+-]*$')",
    }


def ts_parse_sql(col: str, tz: str, fmt: str | None = None) -> str:
    """SQL that parses a VARCHAR column expression to a UTC TIMESTAMP (NULL when it cannot be parsed).

    An explicit ``fmt`` (--ts-format) is tried first; a format with %z or %Z gives an instant, any other is read in
    ``tz``. Then: 10-digit UNIX seconds, 13-digit milliseconds, seconds with a fraction, 14-digit yyyymmddHHMMSS (read
    in ``tz``), ISO 8601 or similar text with Z, a numeric offset or a UTC/GMT suffix, and text without a zone (read
    in ``tz``). Anything else is left unparsed (NULL), never guessed.
    """
    x = _ts_tests(col)
    s = x["s"]

    def to_utc(e):
        return e if tz == "UTC" else f"timezone('UTC', timezone({_lit(tz)}, {e}))"

    head = ""
    if fmt:
        f_ts = f"try_strptime({s}, {_lit(fmt)})"
        conv = f"CAST({f_ts} AS TIMESTAMP)" if _fmt_zoned(fmt) else to_utc(f_ts)   # session time zone is UTC
        head = f"WHEN {f_ts} IS NOT NULL THEN {conv} "
    compact_ts = to_utc("try_strptime(" + s + ", '%Y%m%d%H%M%S')")
    naive_ts = to_utc("try_cast(" + s + " AS TIMESTAMP)")
    return (f"CASE WHEN {s} IS NULL OR {s} = '' THEN NULL {head}"
            f"WHEN {x['sec']} THEN make_timestamp(CAST({s} AS BIGINT) * 1000000) "
            f"WHEN {x['ms']} THEN make_timestamp(CAST({s} AS BIGINT) * 1000) "
            f"WHEN {x['frac']} THEN make_timestamp(CAST(round(CAST({s} AS DECIMAL(22,9)) * 1000000) AS BIGINT)) "
            f"WHEN {x['compact']} THEN {compact_ts} "
            f"WHEN {x['off']} THEN CAST(try_cast({s} AS TIMESTAMPTZ) AS TIMESTAMP) "
            f"WHEN {x['zone_word']} THEN NULL "
            f"WHEN regexp_matches({s}, '^[0-9]+$') THEN NULL "
            f"ELSE {naive_ts} END")


def ts_precision_sql(col: str, ts: str, fmt: str | None = None) -> str:
    """SQL for ts_precision, given the raw column and the (already range-checked) parsed timestamp ``ts``."""
    x = _ts_tests(col)
    s = x["s"]
    head = f"WHEN try_strptime({s}, {_lit(fmt)}) IS NOT NULL THEN '{_fmt_precision(fmt)}' " if fmt else ""
    return (f"CASE WHEN ({ts}) IS NULL THEN NULL {head}WHEN {x['sec']} THEN 's' WHEN {x['ms']} THEN 'ms' "
            f"WHEN {x['frac']} THEN 'subsecond' WHEN {x['compact']} THEN 's' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}[.,][0-9]') THEN 'subsecond' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}') THEN 's' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}') THEN 'minute' ELSE 'day' END")


def ts_assumed_sql(col: str, ts: str, fmt: str | None = None) -> str:
    """SQL for ts_assumed_tz: true when the value carried no zone and --assume-tz was applied."""
    x = _ts_tests(col)
    natural = f"NOT ({x['sec']} OR {x['ms']} OR {x['frac']} OR {x['off']})"
    if fmt:
        natural = (f"CASE WHEN try_strptime({x['s']}, {_lit(fmt)}) IS NOT NULL THEN "
                   f"{'false' if _fmt_zoned(fmt) else 'true'} ELSE {natural} END")
    return f"(({ts}) IS NOT NULL AND {natural})"


def _ts_bound(e: str, bounds) -> str:
    lo, hi = bounds
    return (f"CASE WHEN ({e}) >= TIMESTAMP '{lo:%Y-%m-%d %H:%M:%S}' AND ({e}) < TIMESTAMP '{hi:%Y-%m-%d %H:%M:%S}' "
            f"THEN ({e}) END")


def ts_sql(col: str, tz: str, fmt: str | None = None, bounds=None) -> tuple[str, str, str]:
    """(ts_utc, ts_precision, ts_assumed_tz) as single SQL expressions over a VARCHAR column expression.

    With ``bounds`` (from :func:`plausible_range`), parsed values outside the range are NULL.
    """
    ts = ts_parse_sql(col, tz, fmt)
    if bounds:
        ts = _ts_bound(ts, bounds)
    return ts, ts_precision_sql(col, ts, fmt), ts_assumed_sql(col, ts, fmt)


_URL_HOST = ("nullif(regexp_extract(replace(regexp_replace(trim({u}), '[\\t\\r\\n]', '', 'g'), '\\', '/'), "
             "'^[A-Za-z][A-Za-z0-9+.-]*:/*(?:[^/?#]*@)?(\\[[^\\]/?#]*\\]|[^/?#:]+)', 1), '')")
# The host, percent-decoded where that gives valid UTF-8 and kept as written where it does not (for example %FF);
# NULL when no host can be read (counted by the analysis as unparsed click URLs). Never fails.
URL_DOMAIN_SQL = f"lower(coalesce(try(url_decode({_URL_HOST})), {_URL_HOST}))"


def category_text_sql(c: str) -> str:
    """A categories cell as the canonical text every source writes: a JSON array (the cell holds one) as compact
    JSON, any other text s as ["s"]; an empty cell stays empty. An activity export in JSON stores a category the
    same way, so copies of one event in two exports match."""
    return (f"(CASE WHEN {c} IS NULL OR {c} = '' THEN {c} "
            f"WHEN json_valid({c}) AND json_type({c}) = 'ARRAY' THEN CAST(json({c}) AS VARCHAR) "
            f"ELSE CAST(to_json([{c}]) AS VARCHAR) END)")


def canonical_categories(con) -> int:
    """Rewrite the category values that a store written by an earlier build holds as the raw CSV cell (``promo``)
    into the text every source writes now (category_text_sql), so the records already in a case match new copies of
    the same events. Values already in that form are left as they are. Returns the number of records rewritten."""
    from valkyrie_ir import store
    if not store.has_table(con, "sg_event"):
        return 0
    e = category_text_sql("category")
    where = f"category IS NOT NULL AND category <> '' AND category IS DISTINCT FROM {e}"
    n = con.execute(f"SELECT count(*) FROM sg_event WHERE {where}").fetchone()[0]
    if n:
        con.execute(f"UPDATE sg_event SET category = {e} WHERE {where}")
    return n


_TRIMMED_FIELDS = ("originating_ip", "outbound_ip", "api_key_id", "credential_id", "message_id", "recv_message_id",
                   "subuser")


def _cell_sql(field: str, c: str) -> str:
    """A field of sg_event as intake derives it from the text ``c`` of its activity CSV cell."""
    if field in ("event", "email"):
        return f"lower(trim({c}))"
    if field in _TRIMMED_FIELDS:
        return f"trim({c})"
    if field == "category":
        return category_text_sql(c)
    return c


def _field_expr(field: str, idx: int | None) -> str:
    if idx is None:
        return "NULL"
    return _cell_sql(field, f"t.c{idx}")


def key_readable(key: str) -> bool:
    """Whether a top-level key of a stored record can be read by its name (json_key_path): not the empty key, a key
    of asterisks only (DuckDB reads it as a wildcard) or a key that holds a NUL character."""
    return bool(key) and key.strip("*") != "" and "\x00" not in key


def json_key_path(key: str) -> str:
    """The DuckDB JSON path of top-level key ``key`` (key_readable): the key as a quoted JSONPath member, so that a
    key that starts with '$' or '/' or holds a '.', a '[' or a quote is read as a name and not as a path."""
    return '$."' + key.replace("\\", "\\\\").replace('"', '\\"') + '"'


# The sg_event columns that intake derives from each activity record, in table order (sg_event also holds the
# evidence_id, the ordinal, record_id, row_sha256 and raw itself).
DERIVED_EVENT_COLUMNS = ("ts_raw", "ts_utc", "ts_precision", "ts_assumed_tz", "event", "message_id", "msg_root",
                         "recv_message_id", "api_key_id", "credential_id", "email", "email_domain", "from_addr",
                         "subject", "originating_ip", "outbound_ip", "outbound_ip_type", "reason", "url", "url_domain",
                         "mx", "attempt", "asm_group_id", "template_id", "category", "subuser", "user_agent")
MSG_ROOT_SQL = "CASE WHEN {m} IS NULL OR {m} = '' THEN NULL ELSE split_part({m}, '.', 1) END"
EMAIL_DOMAIN_SQL = "nullif(regexp_extract({e}, '@([^@\\s<>|`\"]+)$', 1), '')"


def _event_keys(e: dict) -> dict[str, list[str]]:
    """Field -> the keys of the stored raw record that intake read it from, in the order it tried them: for an
    activity CSV the key of the mapped column (a repeated header name is stored as name_2, name_3 ...), for an
    activity JSON export the mapped key and its alternates."""
    cmap = e.get("column_map") or {}
    if e.get("source_type") == "sendgrid-activity-json":
        alts = e.get("column_alternates") or {}
        return {f: [k] + list(alts.get(f) or []) for f, k in cmap.items()}
    header = list(e.get("header") or [])
    keys = _json_keys(header)
    pos = e.get("column_positions") or {}
    out = {}
    for f, col in cmap.items():
        i = pos.get(f)
        ok = isinstance(i, int) and not isinstance(i, bool) and 0 <= i < len(header) and header[i] == col
        out[f] = [keys[i] if ok else col]
    return out


def _recorded_bounds(e: dict):
    """The plausible-time range intake applied to this entry, as recorded; for an entry that records none, the range
    of its intake time."""
    rng = e.get("ts_plausible_range") or {}
    try:
        return (datetime.strptime(rng["from_utc"], "%Y-%m-%dT%H:%M:%SZ"),
                datetime.strptime(rng["to_utc"], "%Y-%m-%dT%H:%M:%SZ"))
    except (KeyError, TypeError, ValueError):
        pass
    try:
        when = datetime.strptime(e.get("intake_utc") or "", "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return plausible_range(when)


def verify_event_rows(con, e: dict) -> list[str]:
    """'verify' for the sg_event rows of one parsed activity export (CSV or JSON): per record, record_id, row_sha256
    (the SHA-256 of raw), and every column in DERIVED_EVENT_COLUMNS against the value intake derives from the stored
    raw record with the column map, alternate keys, time zone, timestamp format and plausible-time range the manifest
    records; and the record numbers 1 to N, each once. One query over the rows. A category stored by an earlier build
    as the raw CSV cell (rewritten by the next intake, canonical_categories) is accepted. A field whose key cannot be
    read back by name (key_readable) is reported as not checked."""
    from valkyrie_ir.sendgrid import activity_json
    from valkyrie_ir.sendgrid.schema import shown_name
    eid = e["evidence_id"]
    keys = _event_keys(e)
    out = []
    unreadable = {f: [k for k in ks if not key_readable(k)] for f, ks in keys.items()}
    for f, ks in sorted(unreadable.items()):
        if ks:
            out.append(f"evidence {eid}: the stored {f} cannot be checked: the column or key "
                       f"{', '.join(shown_name(k) or repr(k) for k in ks)} cannot be read back from the raw record "
                       f"by its name")
            del keys[f]
    is_json = e.get("source_type") == "sendgrid-activity-json"
    read = list(dict.fromkeys(k for ks in keys.values() for k in ks))   # every key, read in one call per record
    place = {k: i + 1 for i, k in enumerate(read)}

    def text(k: str) -> str:
        return f"_jv[{place[k]}]"

    def derived(field: str) -> str:
        ks = keys.get(field)
        if not ks:
            return "NULL"
        if is_json:
            return activity_json.first_held([activity_json.one_sql(field, k, text(k)) for k in ks])
        return activity_json.first_held([_cell_sql(field, text(k)) for k in ks])

    tz = e.get("assume_tz") or "UTC"
    fmt = e.get("ts_format")
    bounds = _recorded_bounds(e)
    fields = [f for f in ALIASES if f != "ts"]
    jv = f"json_extract_string(raw, [{', '.join(_lit(json_key_path(k)) for k in read)}])" if read else "NULL"
    inner = (f"SELECT *, {derived('ts')} AS d_ts_raw, " + ", ".join(f"{derived(f)} AS d_{f}" for f in fields)
             + f" FROM (SELECT *, {jv} AS _jv FROM sg_event WHERE evidence_id = ?)")
    parsed = ts_parse_sql("d_ts_raw", tz, fmt)
    mid = f"SELECT *, {_ts_bound(parsed, bounds) if bounds else parsed} AS d_ts_utc FROM ({inner})"
    want = {"ts_raw": "d_ts_raw", "ts_utc": "d_ts_utc",
            "ts_precision": ts_precision_sql("d_ts_raw", "d_ts_utc", fmt),
            "ts_assumed_tz": ts_assumed_sql("d_ts_raw", "d_ts_utc", fmt),
            "msg_root": MSG_ROOT_SQL.format(m="d_message_id"),
            "email_domain": EMAIL_DOMAIN_SQL.format(e="d_email"),
            "url_domain": URL_DOMAIN_SQL.format(u="d_url"),
            **{f: f"d_{f}" for f in fields}}
    skip = {"ts": ("ts_raw", "ts_utc", "ts_precision", "ts_assumed_tz"), "message_id": ("message_id", "msg_root"),
            "email": ("email", "email_domain"), "url": ("url", "url_domain")}
    unchecked = {c for f, ks in unreadable.items() if ks for c in skip.get(f, (f,))}
    checks = {"record_id": f"record_id <> sha256({_lit(e['sha256'] + ':')} || CAST(ordinal AS VARCHAR))",
              "row_sha256": "sha256(CAST(raw AS VARCHAR)) <> row_sha256"}
    for c in DERIVED_EVENT_COLUMNS:
        if c not in unchecked:
            checks[c] = f"{c} IS DISTINCT FROM {want[c]}"
    if not is_json and keys.get("category"):
        checks["category"] += f" AND category IS DISTINCT FROM {text(keys['category'][0])}"
    row = con.execute(f"SELECT {', '.join(f'count(*) FILTER (WHERE {c})' for c in checks.values())}, count(*), "
                      f"count(DISTINCT ordinal), min(ordinal), max(ordinal) FROM ({mid})", [eid]).fetchone()
    for name, n in zip(checks, row):
        if n:
            what = ("its record_id is not the one its evidence SHA-256 and record number give" if name == "record_id"
                    else "its row_sha256 is not the SHA-256 of its raw record" if name == "row_sha256"
                    else f"{name} IS DISTINCT FROM the value intake derives from the record's raw values")
            out.append(f"evidence {eid}: {n:,} record(s) fail the check of {name} ({what})")
    total, distinct, lo, hi = row[len(checks):]
    if total and (distinct != total or lo != 1 or hi != total):
        out.append(f"evidence {eid}: the record numbers are not 1 to {total:,}, each once (found {distinct:,} "
                   f"distinct, from {lo} to {hi})")
    return out


# ----- zip containers ----------------------------------------------------------------------------------------

def _make_writable(path: Path) -> None:
    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            p = os.path.join(root, name)
            if not os.path.islink(p):
                os.chmod(p, os.stat(p).st_mode | stat.S_IWUSR)
    os.chmod(path, os.stat(path).st_mode | stat.S_IWUSR)


def _remove_tree(case: Case, path: Path) -> None:
    if path.exists():
        case.guard_output(path)
        _make_writable(path)
        shutil.rmtree(path)


def _referenced_extractions(case: Case) -> set[str]:
    out = set()
    for e in case.evidence:
        p = case.resolve(e.get("extracted_path"))
        if p is not None:
            out.add(p.parent.name)
    return out


def work_dir(case: Case) -> Path:
    return case.analysis_dir / "work"


def remove_extraction_leftovers(case: Case, dry_run: bool = False) -> list[str]:
    """Remove partial extractions (``extracted/.tmp-*``), extraction directories no manifest entry refers to, and
    temporary working copies (``work/``), left by an interrupted or failed intake. Run under the case lock. Returns
    the case-relative paths."""
    removed = []
    d = case.extracted_dir
    if d.is_dir() and not d.is_symlink():
        keep = _referenced_extractions(case)
        for p in sorted(d.iterdir()):
            if p.is_dir() and not p.is_symlink() and p.name not in keep:
                removed.append(case.rel(p))
                if not dry_run:
                    _remove_tree(case, p)
    return removed + remove_work_files(case, dry_run)


def remove_work_files(case: Case, dry_run: bool = False) -> list[str]:
    """Remove the temporary working copies in ``work/`` (stage files, transcoded copies). Run under the case lock.
    Returns the case-relative paths."""
    removed = []
    w = work_dir(case)
    if w.is_dir() and not w.is_symlink():
        for p in sorted(w.iterdir()):
            removed.append(case.rel(p))
            if not dry_run:
                if p.is_dir() and not p.is_symlink():
                    _remove_tree(case, p)
                else:
                    case.guard_output(p)
                    p.unlink(missing_ok=True)
    return removed


def _check_zip(zpath: Path, label) -> None:
    """Refuse encrypted members and compression methods Python cannot read before anything is extracted."""
    try:
        with zipfile.ZipFile(zpath) as z:
            infos = z.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError) as e:
        raise IntakeError(f"{label}: the zip file is damaged, truncated or unsupported ({e})") from None
    for i in infos:
        if i.is_dir():
            continue
        if i.flag_bits & 0x1:
            raise IntakeError(f"{label}: member {i.filename!r} is encrypted. valkyrie-ir does not decrypt archives. "
                              f"Decrypt a copy with the password from the sender (keep the original and its hash), "
                              f"put the decrypted zip or its files in evidence/ and intake those. Nothing was "
                              f"changed.")
        if i.compress_type not in ZIP_METHODS:
            name = {9: "Deflate64", 12: "bzip2", 14: "LZMA", 93: "Zstandard", 98: "PPMd"}.get(i.compress_type, "")
            raise IntakeError(f"{label}: member {i.filename!r} uses compression method {i.compress_type}"
                              f"{f' ({name})' if name else ''}, which this tool cannot read (Windows Explorer writes "
                              f"Deflate64 for large files). Extract a copy with 7-Zip or unzip into evidence/ "
                              f"(keep the original zip and its hash) and intake the extracted files. Nothing was "
                              f"changed.")


MEMBER_NAME_MAX = 200   # characters of a member's name kept in the name of its extracted copy


def _extract_zip(case: Case, zpath: Path, zsha: str, max_bytes: int, label) -> tuple[Path, list[dict]]:
    """Extract every member into a temporary directory, then move it into place. Returns (dir, members)."""
    _check_zip(zpath, label)
    final = case.guard_output(case.extracted_dir / zsha[:16])
    tmp = case.guard_output(case.extracted_dir / f".tmp-{zsha[:16]}")
    if zsha[:16] in _referenced_extractions(case):
        raise IntakeError(f"{label}: its extraction directory is already used by evidence in this case")
    _remove_tree(case, final)
    if case.extracted_dir.is_dir():
        for old in case.extracted_dir.glob(f".tmp-{zsha[:16]}*"):   # left by an interrupted run
            _remove_tree(case, old)
    tmp.mkdir(parents=True)
    members = []
    try:
        with zipfile.ZipFile(zpath) as z:
            infos = [i for i in z.infolist() if not i.is_dir()]
            total = sum(i.file_size for i in infos)
            if total > max_bytes:
                raise IntakeError(f"{label}: {total:,} bytes uncompressed exceeds the limit of {max_bytes:,} "
                                  f"(raise it with --max-uncompressed-gb)")
            for idx, i in enumerate(infos):
                name = i.filename
                base = os.path.basename(name)
                if name.startswith("__MACOSX/") or base.startswith("._"):
                    members.append({"member": name, "skipped": "macOS resource-fork stub"})
                    continue
                if i.compress_size and i.file_size / i.compress_size > ZIP_MAX_RATIO:
                    raise IntakeError(f"{label}: member {name!r} has a compression ratio above {ZIP_MAX_RATIO}")
                # the file name of the extracted copy: cut, so that a member with a name as long as a file system
                # allows still gets its number in front
                # (an address in the name is masked first: the extracted copy's path is recorded)
                safe = (re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(_privacy().redact(name)))
                        or "member")[:MEMBER_NAME_MAX]
                target = case.guard_output(tmp / f"{idx:03d}_{safe}")
                written = 0
                with z.open(i) as src, open(target, "wb") as dst:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        written += len(chunk)
                        dst.write(chunk)
                    left = getattr(src, "_compress_left", 0)
                    dec = getattr(src, "_decompressor", None)
                    if left or (dec is not None and hasattr(dec, "eof") and not dec.eof):
                        raise IntakeError(f"{label}: member {name!r} holds more data than its header declares")
                if written != i.file_size:
                    raise IntakeError(f"{label}: member {name!r} is {written:,} bytes, header says {i.file_size:,}")
                members.append({"member": name, "file": target.name})
        os.replace(tmp, final)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, OSError) as e:
        _remove_tree(case, tmp)
        raise IntakeError(f"{label}: the zip file is damaged or truncated ({e}); nothing was changed") from None
    except (RuntimeError, NotImplementedError) as e:   # encrypted or unsupported members missed by _check_zip
        _remove_tree(case, tmp)
        raise IntakeError(f"{label}: the zip file cannot be read ({e}); nothing was changed") from None
    except BaseException:
        _remove_tree(case, tmp)
        raise
    if not any("file" in m for m in members):
        # Nothing was extracted (only folders or macOS stubs): no manifest entry would refer to the directory.
        _remove_tree(case, final)
    for m in members:
        if "file" in m:
            m["path"] = final / m.pop("file")
    return final, members


# Zip members with these names are documents, not exports: recorded as not a CSV, whatever their first line holds.
NOT_CSV_NAMES = {".md": "a Markdown file", ".markdown": "a Markdown file", ".rst": "a text file",
                 ".pdf": "a PDF file", ".htm": "an HTML file", ".html": "an HTML file", ".rtf": "an RTF file",
                 ".doc": "a Word file", ".docx": "a Word file", ".xls": "an Excel file", ".xlsx": "an Excel file",
                 ".eml": "an e-mail", ".msg": "an e-mail"}
# Members not named like a CSV (a README, notes, or an export Excel saved as "Unicode Text" .txt) are parsed only when
# their first line names at least one column the tool recognizes (or one named by --map).
CSV_NAMES = (".csv", ".tsv", ".psv")
NOT_CSV = "not a CSV"


def not_parsed_advice(e: dict, case_ref: str = "CASE") -> str:
    """What to do about a zip member that was not parsed (``e`` is its manifest entry)."""
    ack = (f"if it is not needed, record that with 'valkyrie-ir evidence annotate {case_ref} {e['evidence_id']} "
           f"--acknowledge-not-parsed' (later reports then list it as information)")
    if str(e.get("reason") or "").startswith(NOT_CSV):
        return f"If it does hold an export, extract a copy into evidence/ and intake it directly; {ack}"
    return (f"Intake the zip again with the options that fit this member (for example --source, --map, --delimiter, "
            f"--encoding or --accept-unaccounted-lines); only members not yet parsed are read. Or, {ack}")


def _first_line(head: bytes, utf16: bool) -> str:
    """The first line of a member's start, decoded leniently (for the delimiter check only; never shown)."""
    if utf16:
        text = head[: len(head) - len(head) % 2].decode("utf-16", errors="replace")
    else:
        text = head.removeprefix(b"\xef\xbb\xbf").decode("utf-8", errors="replace")
    text = text.lstrip("\ufeff")
    return re.split(r"[\r\n]", text, maxsplit=1)[0]


def _header_shown(header: list[str], maps: dict | None = None) -> str:
    """The header cells for a message, when at least one of them names a column the tool recognizes (or one named
    by --map); otherwise only their number, so that a line of text (a README or a note read as a CSV) is not
    echoed."""
    known = {n for names in ALIASES.values() for n in names}
    if any(normalize(h) in known or h in (maps or {}) for h in header):
        return str(header)
    return (f"its {len(header):,} column(s) (not shown: none of them names a column this tool recognizes, so the "
            f"first line may be text rather than a header)")


_OTHER_DELIMITERS = (",", "\t", ";", "|")
_DELIMITER_ARG = {",": "','", "\t": "$'\\t' (bash syntax for a tab)", ";": "';'", "|": "'|'"}


def _known_columns(line: str, delim: str, maps: dict) -> int:
    """How many cells of a first line, split at ``delim``, name a column the tool recognizes or one named by --map."""
    try:
        cells = next(csv.reader(io.StringIO(line, newline=""), delimiter=delim), [])
    except csv.Error:
        return 0
    known = {n for names in ALIASES.values() for n in names}
    return sum(1 for h in cells if normalize(h) in known or h in maps)


def _member_kind(path: Path, opts: dict, label) -> tuple[str, str | None]:
    """(compression, reason it cannot be the wanted source) for a zip member, judged by its name and content. The
    reason never quotes the member's content.

    During an activity intake, a member whose first line names export columns only when split at another delimiter
    (tab, ';', '|' or ','), or only when read as UTF-16, is recorded with the options that read it. A member not
    named .csv, .tsv or .psv whose first line names no export column under any of these delimiters is "not a CSV"
    (for example a README). A member named like a CSV is left to the parse attempt, which reports what it finds."""
    comp = _compression(path)
    suffixes = [s.lower() for s in path.suffixes]
    if suffixes[-1:] == [".gz"]:
        suffixes = suffixes[:-1]
    doc = NOT_CSV_NAMES.get(suffixes[-1]) if suffixes else None
    if opts["source"] == "sendgrid-activity-csv" and doc:
        return comp, f"{NOT_CSV}: {doc} ({suffixes[-1]}, for example a README); it is kept in the case unparsed"
    if comp == "zip":
        return comp, "a zip inside the zip; extract it and intake it separately"
    head = _head_bytes(path, comp, 4096, label)
    if not head:
        return comp, "the member is empty"
    utf16 = head.startswith((b"\xff\xfe", b"\xfe\xff"))
    # Little-endian UTF-16 without a byte order mark: a NUL after every character of the first line.
    first_units = head[:200]
    utf16_nobom = (not utf16 and len(first_units) >= 8 and first_units[1::2].count(0) == len(first_units[1::2])
                   and 0 not in first_units[0::2])
    as_utf16 = opts["source"] == "sendgrid-activity-json" and (utf16 or opts.get("encoding") == "utf-16")
    if as_utf16 and opts.get("encoding") != "utf-16":
        return comp, "UTF-16 encoded; intake the zip again with --encoding utf-16"
    # JSON is told by its first character after any amount of white space (not by a fixed head of the member).
    try:
        first = first_character(path, comp, label, "utf-16" if as_utf16 else "utf-8")
    except NotUtf16 as e:   # --encoding utf-16 for the zip, and this member (a README, a UTF-8 file) is not UTF-16
        return comp, str(e)
    looks_json = first in ("[", "{")
    if opts["source"] in ("sendgrid-stats-json", "sendgrid-activity-json"):
        if first is None:
            return comp, "the member holds only white space"
        if not looks_json:
            return comp, f"content does not look like JSON for --source {opts['source']}"
        return comp, None
    if looks_json:
        return comp, ("JSON content, not an activity CSV; if it is an activity export in JSON, intake the zip again "
                      "with --source sendgrid-activity-json, and if it is Stats API output, intake the zip again with "
                      "--source sendgrid-stats-json")
    enc = opts.get("encoding") or "utf-8"
    if utf16_nobom:
        return comp, ("UTF-16 without a byte order mark, which the CSV reader cannot read: extract a copy, convert it "
                      "to UTF-8 (for example iconv -f UTF-16LE -t UTF-8), keep the original and its hash, and intake "
                      "the copy")
    as_utf16 = utf16 or enc == "utf-16"
    if b"\x00" in head and not as_utf16:
        return comp, "binary content (NUL bytes), not a CSV"
    line = _first_line(head, as_utf16)
    delim = opts.get("delimiter") or ","
    maps = opts.get("overrides") or {}
    if _known_columns(line, delim, maps):
        return comp, None   # the parse attempt reports anything else, such as a missing --encoding utf-16
    others = [d for d in _OTHER_DELIMITERS if d != delim and _known_columns(line, d, maps)]
    if others:
        d = max(others, key=lambda x: _known_columns(line, x, maps))
        need = [f"--delimiter {_DELIMITER_ARG[d]}"]
        if as_utf16 and enc != "utf-16":
            need.append("--encoding utf-16")
        name = {"\t": "tab"}.get(d, repr(d))
        return comp, (f"another delimiter: its first line names export columns when split at {name}, not at "
                      f"{delim!r}{' (read as UTF-16)' if as_utf16 and enc != 'utf-16' else ''}; intake the zip again "
                      f"with {' and '.join(need)} (the line is not shown)")
    if suffixes and suffixes[-1] in CSV_NAMES:
        return comp, None   # named like a CSV: the parse attempt says which columns it could not map
    kind = f"a {suffixes[-1]} file" if suffixes else "a file without a .csv name"
    if not any(d in line for d in _OTHER_DELIMITERS):
        what = "holds no delimiter (',', tab, ';' or '|')"
    else:
        what = "names none of the columns of an export under any of the delimiters ',', tab, ';' and '|'"
    return comp, (f"{NOT_CSV}: {kind} whose first line {what}, so it is text such as a README, not a delimited "
                  f"export (the line is not shown); it is kept in the case unparsed")


# ----- intake -------------------------------------------------------------------------------------------------

def _readable_path(path: Path, parent=None):
    """DuckDB treats [ ] * ? { } in a path as a glob. Read such files through a link in a glob-free directory, made
    under ``parent`` when given: a folder the connection may read (store.connect ``allowed_directories``), as DuckDB
    1.4 checks the link's own path and DuckDB 1.5 the file it points to. A ``parent`` whose own path holds such a
    character is not used."""
    if not (_GLOB_CHARS & set(str(path))):
        return str(path), None
    if parent is not None and _GLOB_CHARS & set(str(parent)):
        parent = None
    if parent is not None:
        Path(parent).mkdir(parents=True, exist_ok=True)
    d = tempfile.mkdtemp(prefix="valkyrie_", dir=parent)
    if _GLOB_CHARS & set(d):
        raise IntakeError(f"{path}: the file name contains glob characters; rename a copy and intake that")
    alias = os.path.join(d, "evidence" + "".join(path.suffixes[-2:]))
    try:
        os.symlink(path, alias)
    except OSError:
        shutil.rmtree(d, ignore_errors=True)
        raise IntakeError(f"{path}: the file name contains glob characters ([ ] * ? {{ }}); rename a copy of the "
                          f"file and intake that") from None
    return alias, d


def _writable(path: Path) -> bool:
    """True when any write permission bit is set (os.access is always true for root, so it is not used)."""
    return bool(os.stat(path).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def check_options(opts: dict) -> None:
    """Refuse an option that does not fit the source type, so that none is silently ignored."""
    if opts["source"] not in SOURCES:
        raise IntakeError(f"unknown --source {opts['source']!r}; supported: {', '.join(SOURCES)}")
    if len(opts.get("delimiter") or ",") != 1:
        raise IntakeError("--delimiter must be a single character")
    if (opts.get("encoding") or "utf-8") not in ENCODINGS:
        raise IntakeError(f"--encoding must be one of {', '.join(ENCODINGS)}")
    src = sources.get(opts["source"])
    given = [flag for key, flag, on in sources.GENERAL_OPTIONS if key not in src.uses and on(opts)]
    if given:
        used = [flag for key, flag, _on in sources.GENERAL_OPTIONS if key in src.uses]
        raise IntakeError(f"{', '.join(given)} {'does' if len(given) == 1 else 'do'} not apply to --source "
                          f"{src.name}: " + (f"of these options it takes only {', '.join(used)}" if used
                                             else "it takes none of these options")
                          + (" (the requested window is that of an activity export: other evidence covers no time)"
                             if any(f.startswith("--requested-") for f in given) else ""))
    mod = sources.module(opts["source"])
    accepted = getattr(mod, "OPTIONS", ()) if mod else ()
    given = [k for k in sources.PACK_OPTIONS if opts.get(k) is not None and k not in accepted]
    if given:
        raise IntakeError(f"{', '.join('--' + k.replace('_', '-') for k in given)} "
                          f"{'does' if len(given) == 1 else 'do'} not apply to --source {opts['source']}")
    if mod:
        mod.check_options(opts)


def _sidecar_name(path: Path) -> bool:
    return path.name.lower().endswith(sources.SIDECAR_SUFFIXES)


def read_sidecar(case: Case, main: Path, role: str, explicit=None, suffixes: tuple[str, ...] = ()) -> tuple | None:
    """A file read with evidence file ``main``: ``explicit`` when given (an intake option), else the first of
    ``<base><suffix>`` and ``<name><suffix>`` that exists next to ``main``, where <name> is its file name and
    <base> that name without its last extension (and a '.gz' before it). Returns (manifest record, bytes) or None.
    The record holds role, path, realpath, sha256, size_bytes and writable_at_intake. A sidecar must lie in the
    folder of ``main`` or in an evidence folder of the case, and is at most MAX_SIDECAR_BYTES."""
    if explicit is not None:
        cands = [Path(os.path.abspath(explicit))]
    else:
        name = main.name
        base = name[:-3] if name.lower().endswith(".gz") else name
        base = base.rsplit(".", 1)[0] if "." in base else base
        cands = [main.with_name(b + sfx) for sfx in suffixes for b in dict.fromkeys((base, name))]
    for c in cands:
        if not c.exists():
            if explicit is not None:
                raise IntakeError(f"{c} does not exist, so it is not read as the {role} of {main.name}")
            continue
        if not c.is_file():
            raise IntakeError(f"{c} is not a regular file, so it is not read as the {role} of {main.name}")
        real = Path(os.path.realpath(c))
        if real.parent != Path(os.path.realpath(main)).parent and \
                not any(_inside(real, d) for d in case.evidence_dirs()):
            raise IntakeError(f"{c} is neither in the folder of {main.name} nor in an evidence folder of the case, "
                              f"so it is not read as its {role}; copy it next to {main.name}")
        try:
            with open(c, "rb") as fh:
                data = fh.read(MAX_SIDECAR_BYTES + 1)
        except OSError as e:
            raise IntakeError(f"{c}: cannot read ({e}), so it is not read as the {role} of {main.name}") from None
        if len(data) > MAX_SIDECAR_BYTES:
            raise IntakeError(f"{c}: larger than {MAX_SIDECAR_BYTES:,} bytes, so it is not read as the {role} of "
                              f"{main.name}")
        return ({"role": role, "path": case.rel(c), "realpath": case.rel(real),
                 "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
                 "writable_at_intake": _writable(c)}, data)
    return None


def intake(case: Case, con, files: list[Path], opts: dict, commit) -> dict:
    """Hash, parse and commit each file in turn.

    ``commit(entries, replaced, protect_dir)`` adds the entries of one file (or one zip with its members) to the
    manifest before the next file is read; the caller writes the manifest and the audit entry of the files committed
    so far from time to time and when the command ends or fails, so a later failure leaves every earlier file
    recorded. A file already in the case at the same path with the same SHA-256 is skipped, so a failed command can be
    re-run. A zip already in the case has its members that were not parsed tried again with this intake's options.
    Returns {"added": [...], "skipped": [...]}. A gzip stream (a file or a zip member) may decompress to at most
    ``opts["max_uncompressed_bytes"]`` (--max-uncompressed-gb) and MAX_RATIO times its size.
    """
    token = _DECOMPRESSED_LIMIT.set(opts.get("max_uncompressed_bytes"))
    try:
        return _intake(case, con, files, opts, commit)
    except BaseException:
        # Each reader removes its working copies in a finally clause. They are removed here again, in a frame that
        # is waiting on a call: when a signal handler raises Interrupted inside a loop, CPython 3.13 can leave that
        # loop's frame without running its finally clause (seen with 3.13.18; not with 3.12 or 3.10).
        try:
            remove_work_files(case)
        except Exception:
            pass
        raise
    finally:
        _DECOMPRESSED_LIMIT.reset(token)


def _intake(case: Case, con, files: list[Path], opts: dict, commit) -> dict:
    check_options(opts)
    opts = dict(opts, _work_dir=case.guard_output(work_dir(case)), _case=case)
    src = sources.get(opts["source"])
    with_sidecars = sources.reads_sidecars(src.name)
    added, skipped = [], []
    for f in files:
        p = Path(os.path.abspath(f))
        if not p.is_file():
            raise IntakeError(f"{p} is not a regular file")
        protect = case.check_evidence_location(p)
        rel = case.rel(p)
        from valkyrie_ir.sendgrid import privacy
        if privacy.redact(rel) != rel:
            # case.json, its copies and the audit log record the path of every evidence file as it is
            raise IntakeError(f"{privacy.redact(rel)}: the path of the file holds an e-mail address or an API key "
                              f"value, and case.json and the audit log record evidence paths as they are. Give a "
                              f"copy of the file a name without it, keep the original and its hash, and intake the "
                              f"copy. Nothing was changed.")
        if with_sidecars and _sidecar_name(p):
            skipped.append({"path": rel, "evidence_id": None,
                            "reason": "named like a file that is read with the file it belongs to (headers, "
                                      "request or request body), not on its own"})
            continue
        comp = _compression(p)
        if comp == "zip" and not src.zip_ok:
            raise IntakeError(f"{p}: a zip cannot be intaken as --source {src.name}. Extract a copy into evidence/ "
                              f"(keep the zip and record its SHA-256, for example with --note) and intake the files")
        stats = _scan(_file_chunks(p))
        sha = stats["sha256"]
        expected = opts.get("expected_sha256")
        if expected and expected.lower() != sha:
            raise IntakeError(f"{p}: SHA-256 {sha} does not match the collection-time hash {expected}")
        prior = case.find_by_sha256(sha)
        # The entry of this very file, when it is in the case: two files can hold the same bytes (an empty response,
        # for example), and only the first entry with that content is find_by_sha256's.
        here = next((e for e in case.with_sha256(sha) if e.get("path") == rel), None)
        if here is not None:
            prior = here
        if prior and prior.get("role") == "container" and comp == "zip":
            retried = _retry_zip(case, con, prior, p, opts)
            if retried:
                commit(retried, True, protect)
                added.extend(retried)
                continue
        if prior and src.repeat_ok and prior.get("source_type") == src.name and prior.get("path") != rel:
            prior = None   # a repeated observation (the same response pulled again): read and recorded again
        if prior:
            if prior.get("path") == rel:
                reason = "already in the case with the same SHA-256"
                if prior.get("role") == "container":
                    left = [m["evidence_id"] for m in case.members_of(prior["evidence_id"])
                            if m.get("role") == "member-not-parsed"]
                    reason += (f"; {len(left):,} member(s) are still not parsed (evidence "
                               f"{', '.join(map(str, left[:10]))}{' ...' if len(left) > 10 else ''}): they were "
                               f"last tried with these options, and are tried again when the options differ"
                               if left else "; no member is left unparsed")
                skipped.append({"path": rel, "evidence_id": prior["evidence_id"], "reason": reason})
                continue
            raise IntakeError(f"{p} is already in the case as evidence {prior['evidence_id']} ({prior['path']}); "
                              f"to correct its window or filter use 'valkyrie-ir evidence annotate'")
        base = {
            "path": rel,
            "realpath": case.rel(os.path.realpath(p)),
            "sha256": sha,
            "size_bytes": stats["size"],
            "custody": ("SHA-256 matched the collection-time hash supplied at intake" if expected
                        else "pre-intake custody unverified: no collection-time hash was supplied"),
            "writable_at_intake": _writable(p),
            "intake_utc": utc_now(),
            "source_type": opts["source"],
            **{k: opts.get(k) for k in METADATA_KEYS},
        }
        same = case.find_by_sha256(sha) if src.repeat_ok else None
        if same:
            base["same_content_as"] = same["evidence_id"]
        if comp == "zip":
            entries = _intake_zip(case, con, p, sha, base, opts)
        else:
            entry = dict(base, evidence_id=case.next_evidence_id(), role="parsed")
            entries = [_parse_one(con, p, comp, stats, entry, opts, rel)]
        commit(entries, False, protect)
        added.extend(entries)
    return {"added": added, "skipped": skipped}


def parse_options(opts: dict) -> dict:
    """The options that decide how a file is parsed (recorded on members that were not parsed)."""
    out = {k: opts.get(k) for k in PARSE_OPTION_KEYS}
    if opts.get("records_key") is not None:
        out["records_key"] = opts["records_key"]
    return out


def _delete_rows(con, ids) -> None:
    from valkyrie_ir import store
    ids = [int(i) for i in ids]
    if ids:
        have = store.existing_tables(con)
        for table in store.all_tables():
            if table in have:
                con.execute(f"DELETE FROM {table} WHERE evidence_id IN ({','.join(map(str, ids))})")


def _attempt_member(con, mpath: Path, mstats: dict, entry: dict, opts: dict, label: str) -> dict:
    """Parse one zip member. A member that is not the wanted source, or that cannot be parsed for a reason the
    analyst can address (no timestamp column, wrong delimiter or encoding, unaccounted lines), is recorded as
    'member-not-parsed' with the reason; intaking the zip again retries it."""
    comp, reason = _member_kind(mpath, opts, label)
    if reason is None:
        try:
            return dict(_parse_one(con, mpath, comp, mstats, entry, dict(opts, map_lenient=True), label),
                        role="parsed")
        except DecompressionLimit:
            raise   # refuses the zip, as a member over the zip's own limits does
        except IntakeError as e:
            raise_if_interrupted()   # an interrupted read is not a reason the analyst can address
            _delete_rows(con, [entry["evidence_id"]])
            reason = str(e)
            if reason.startswith(f"{label}: "):
                reason = reason[len(label) + 2:]
    out = {k: v for k, v in entry.items() if k in _MEMBER_KEYS}
    out.update(role="member-not-parsed", reason=reason, attempt_options=parse_options(opts))
    return out


_MEMBER_KEYS = {"path", "realpath", "sha256", "size_bytes", "custody", "writable_at_intake", "intake_utc",
                "source_type", "evidence_id", "container_evidence_id", "container_sha256", "extracted_path",
                "retries", "annotations", *METADATA_KEYS}
ACK_KEY = "acknowledged_not_parsed"   # set by 'evidence annotate --acknowledge-not-parsed'


def _check_maps(entries: list[dict], opts: dict, label) -> None:
    if opts["source"] not in ("sendgrid-activity-csv", "sendgrid-activity-json"):
        return
    seen = opts.get("_columns_seen", set())
    unused = [c for c in (opts.get("overrides") or {}) if c not in seen]
    if unused:
        raise IntakeError(f"{label}: --map names columns that no member has: {unused}")


def shown_name(text: str) -> str:
    """``text`` with each character that is not printable (str.isprintable: control and format characters such as
    ESC and bidirectional overrides, line breaks, tabs and other white space than the space) written as its Python
    escape (``\\x1b``, ``\\n``, ``\\u202e``), so that a zip member's name, which comes from the evidence, cannot move
    the cursor, start a line or reorder text where its path is printed. Printable text is returned unchanged."""
    if text.isprintable():
        return text
    return "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in text)


def _privacy():
    from valkyrie_ir.sendgrid import privacy
    return privacy


def member_shown(name: str) -> str:
    """A zip member's name as its path (``ZIP!NAME``) records it: an e-mail address or API key value in it masked
    (privacy.redact), characters that are not printable escaped (shown_name)."""
    from valkyrie_ir.sendgrid import privacy
    return shown_name(privacy.redact(name))


def _intake_zip(case: Case, con, zpath: Path, zsha: str, base: dict, opts: dict) -> list[dict]:
    """Members that are not the wanted source, or that cannot be parsed for a reason the analyst can fix, are
    recorded as not parsed; any other failure removes the store rows and the extracted files again. A member's path
    (``ZIP!NAME``) holds its name with addresses masked and the characters that are not printable escaped
    (member_shown); the container's ``members`` lists the names as the zip gives them, with addresses masked."""
    from valkyrie_ir.sendgrid import privacy
    label = base["path"]
    final, members = _extract_zip(case, zpath, zsha, opts["max_uncompressed_bytes"], label)
    next_id = case.next_evidence_id()
    container = dict(base, evidence_id=next_id, role="container",
                     members=[privacy.redact(m["member"]) for m in members])
    entries = [container]
    seen: dict[str, int] = {}
    opts = dict(opts, _columns_seen=set())
    try:
        for m in members:
            next_id += 1
            entry = dict(base, path=f"{label}!{member_shown(m['member'])}", realpath=None, evidence_id=next_id,
                         container_evidence_id=container["evidence_id"], container_sha256=zsha)
            if "skipped" in m:
                entry.update(role="member-skipped", sha256="", size_bytes=0, reason=m["skipped"],
                             custody=f"in container evidence {container['evidence_id']}")
                entries.append(entry)
                continue
            mpath = m["path"]
            mstats = _scan(_file_chunks(mpath))
            entry.update(extracted_path=case.rel(mpath), sha256=mstats["sha256"], size_bytes=mstats["size"],
                         custody=f"extracted from container evidence {container['evidence_id']} ({zsha})")
            dup = case.find_by_sha256(mstats["sha256"])
            dup_id = dup["evidence_id"] if dup else seen.get(mstats["sha256"])
            if dup_id is not None:
                entry.update(role="member-duplicate", duplicate_of=dup_id,
                             reason=f"identical to evidence {dup_id}; not parsed again")
                entries.append(entry)
                continue
            done = _attempt_member(con, mpath, mstats, entry, opts, entry["path"])
            entries.append(done)
            if done["role"] == "parsed":
                seen[mstats["sha256"]] = next_id
        _check_maps(entries, opts, label)
    except BaseException:
        _delete_rows(con, [e["evidence_id"] for e in entries])
        _remove_tree(case, final)
        raise
    for e in entries:
        if e.get("extracted_path"):
            os.chmod(case.resolve(e["extracted_path"]), stat.S_IRUSR | stat.S_IRGRP)
    return entries


def _retry_zip(case: Case, con, container: dict, zpath: Path, opts: dict) -> list[dict]:
    """Try again, with this intake's options, the members of a zip already in the case that were not parsed.

    Only members whose last attempt used different parse options are tried. The extracted copies from the first
    intake are used after their SHA-256 is checked. Each member keeps its evidence id; its entry records the earlier
    attempt under 'retries'. Returns the updated entries (none when no member is left to try).
    """
    now = parse_options(opts)
    targets = [e for e in case.members_of(container["evidence_id"])
               if e.get("role") == "member-not-parsed" and e.get("attempt_options") != now]
    if not targets:
        return []
    opts = dict(opts, _columns_seen=set())
    updated: list[dict] = []
    seen: dict[str, int] = {}
    try:
        for e in targets:
            label = shown_name(e["path"])   # the recorded path holds a raw name in a case from an earlier version
            mpath = case.resolve(e.get("extracted_path"))
            if mpath is None or not mpath.is_file():
                raise IntakeError(f"{label}: the extracted copy {e.get('extracted_path')} is missing; run "
                                  f"'valkyrie-ir verify'")
            mstats = _scan(_file_chunks(mpath))
            if mstats["sha256"] != e["sha256"]:
                raise IntakeError(f"{label}: the extracted copy changed since intake (SHA-256 {mstats['sha256']}, "
                                  f"recorded {e['sha256']}); run 'valkyrie-ir verify'")
            entry = {k: v for k, v in e.items() if k in _MEMBER_KEYS}
            entry["retries"] = list(e.get("retries") or []) + [
                {"intake_utc": utc_now(), "previous_source_type": e.get("source_type"),
                 "previous_reason": e.get("reason"), "requested_via": case.rel(zpath)}]
            entry["source_type"] = opts["source"]
            for k in METADATA_KEYS:
                if opts.get(k) is not None:
                    entry[k] = opts[k]
            dup = case.find_by_sha256(mstats["sha256"])
            dup_id = dup["evidence_id"] if dup else seen.get(mstats["sha256"])
            if dup_id is not None:
                entry.update(role="member-duplicate", duplicate_of=dup_id,
                             reason=f"identical to evidence {dup_id}; not parsed again")
                updated.append(entry)
                continue
            done = _attempt_member(con, mpath, mstats, entry, opts, label)
            if e.get(ACK_KEY) and done["role"] == "member-not-parsed" and done.get("reason") == e.get("reason"):
                done[ACK_KEY] = e[ACK_KEY]   # the same reason as when it was acknowledged
            updated.append(done)
            if done["role"] == "parsed":
                seen[mstats["sha256"]] = e["evidence_id"]
        _check_maps(updated, opts, container["path"])
    except BaseException:
        _delete_rows(con, [e["evidence_id"] for e in targets])
        raise
    return updated


def _parse_one(con, path: Path, comp: str, stats: dict, entry: dict, opts: dict, label) -> dict:
    entry = dict(entry)
    eid = entry["evidence_id"]
    _delete_rows(con, [eid])   # leftovers from an interrupted intake with the same id
    mod = sources.module(opts["source"])
    if mod is not None:
        entry.update(mod.ingest(opts["_case"], con, path, comp, stats, entry, opts, label))
        return entry
    if opts["source"] == "sendgrid-stats-json":
        entry["line_stats"] = {k: stats[k] for k in ("lines", "line_breaks", "line_mode", "blank_lines",
                                                      "final_newline")}
        entry.update(_ingest_stats(con, path, comp, eid, opts, label))
        return entry
    encoding = opts.get("encoding") or "utf-8"
    if comp == "gzip" or encoding == "utf-16":
        units = _gzip_chunks(path, label) if comp == "gzip" else _file_chunks(path)
        if encoding == "utf-16":
            try:
                lines = _line_scan(_decoded(units, "utf-16"), text=True)
            except NotUtf16 as e:
                raise IntakeError(f"{label}: {e}") from None
        else:
            lines = _line_scan(units, text=False)
    else:
        lines = stats
    entry["line_stats"] = {k: lines[k] for k in ("lines", "line_breaks", "line_mode", "blank_lines",
                                                  "final_newline")}
    entry.update(_ingest_activity_csv(con, path, comp, eid, entry["sha256"], lines, opts, label))
    return entry


def _json_keys(header: list[str]) -> list[str]:
    """Header names for the raw JSON, with repeated names suffixed _2, _3, ... so no value is lost."""
    seen: dict[str, int] = {}
    names = set(header)
    out = []
    for h in header:
        seen[h] = seen.get(h, 0) + 1
        key = h
        while seen[h] > 1:   # a suffixed name that another column already has is passed over
            key = f"{h}_{seen[h]}"
            if key not in names:
                break
            seen[h] += 1
        names.add(key)
        out.append(key)
    return out


def _record_start_token(segment: str, delim: str, ts_idx: int) -> str | None:
    """The timestamp-column token of a line inside a value, when the line has the shape of a record start."""
    parts = segment.rstrip("\r").split(delim)
    if len(parts) < 2 or len(parts) <= ts_idx:
        return None
    tok = parts[ts_idx].strip().strip('"').strip()
    return tok or None


def _blank(seg: str, term: str) -> bool:
    return seg == "" or (term == "\n" and seg == "\r")


def _strip_terminator(text: str) -> str:
    for t in ("\r\n", "\n", "\r"):
        if text.endswith(t):
            return text[: -len(t)]
    return text


def _physical_lines(header_breaks: int, blank_positions: list[int], parsed: int, parsed_breaks: dict[int, int],
                    rej_breaks: dict[int, int], want: set[int]) -> tuple[dict, dict, bool]:
    """Map the parser's line numbers to physical lines.

    DuckDB numbers a rejected record by its line as the parser counts it (header = 1, a record spanning several
    physical lines counts once, blank lines count). Walking the records in file order with the line breaks inside
    each one and the physical positions of the blank lines gives each rejected record's physical line, and that of
    the parsed records in ``want`` (by ordinal). Returns (rejected line -> physical, ordinal -> physical, exact).
    """
    inf = float("inf")
    blanks = blank_positions
    pb = sorted(parsed_breaks)
    rj = sorted(rej_breaks)
    wanted = sorted(want)
    p, line, o = 2 + header_breaks, 2, 1
    bi, pi, ri, wi = bisect_left(blanks, p), 0, 0, 0
    rej_map: dict[int, int] = {}
    ord_map: dict[int, int] = {}
    exact = True
    while ri < len(rj) or wi < len(wanted):
        while bi < len(blanks) and blanks[bi] < p:
            bi += 1
        if bi < len(blanks) and blanks[bi] == p:
            p, line, bi = p + 1, line + 1, bi + 1
            continue
        if ri < len(rj) and rj[ri] <= line:
            if rj[ri] < line:
                exact = False
            rej_map[rj[ri]] = p
            p, line = p + 1 + rej_breaks[rj[ri]], line + 1
            ri += 1
            continue
        while pi < len(pb) and pb[pi] < o:
            pi += 1
        left = parsed + 1 - o
        if left <= 0:
            exact = False
            break
        k = min(left,
                (blanks[bi] - p) if bi < len(blanks) else inf,
                (rj[ri] - line) if ri < len(rj) else inf,
                (pb[pi] - o) if pi < len(pb) else inf,
                (wanted[wi] - o) if wi < len(wanted) else inf)
        if k > 0:
            k = int(k)
            p, line, o = p + k, line + k, o + k
            continue
        if wi < len(wanted) and wanted[wi] == o:
            ord_map[o] = p
            wi += 1
        p, line, o = p + 1 + parsed_breaks.get(o, 0), line + 1, o + 1
    for r in rj[ri:]:
        rej_map.setdefault(r, None)
        exact = False
    return rej_map, ord_map, exact


def _read_csv_table(con, stg: str, rej: str, rejscan: str, source: Path, read_comp: str, n: int, delim: str,
                    reader: str, temp: bool = False, alias_dir=None) -> None:
    """Read a CSV of ``n`` columns into table ``stg`` (every cell as text, in file order) and its rejected lines into
    ``rej``: the one read that intake and 'verify' share."""
    cols = ", ".join(f"'c{i}': 'VARCHAR'" for i in range(n))
    enc_opt = "" if reader == "utf-8" else f", encoding = {_lit(reader)}"
    tmpdir = None
    try:
        readable, tmpdir = _readable_path(source, alias_dir)
        con.execute(
            f"CREATE {'TEMP ' if temp else ''}TABLE {stg} AS SELECT * FROM read_csv(?, auto_detect = false, "
            f"header = true, "
            f"columns = {{{cols}}}, delim = ?, quote = '\"', escape = '\"', nullstr = ?, store_rejects = true, "
            f"rejects_table = '{rej}', rejects_scan = '{rejscan}', max_line_size = {MAX_LINE_SIZE}, "
            f"compression = ?{enc_opt})",
            [readable, delim, NULLSTR, "gzip" if read_comp == "gzip" else "none"])
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)


def _raw_sql(header: list[str]) -> str:
    """The stored raw record of a CSV row of staging table ``t``: a JSON object of each column name (a repeated name
    with _2, _3 ...) and the cell's text."""
    return "json_object(" + ", ".join(f"{_lit(k)}, t.c{i}" for i, k in enumerate(_json_keys(header))) + ")"


def verify_file_rows(con, case: Case, e: dict) -> list[str]:
    """'verify' for the records of one parsed activity export against its evidence file: the file is read again as
    intake reads it, and the SHA-256 of each record, in file order, is compared with the stored row_sha256, and the
    rejected records with the stored ones. (verify_event_rows checks every stored column against the stored raw
    record; together they tie each stored value to the file.)"""
    from valkyrie_ir.sendgrid import activity_json
    eid = e["evidence_id"]
    src = case.resolve(e.get("extracted_path") or e.get("realpath"))
    if src is None or not Path(src).is_file():
        return [f"evidence {eid}: its records cannot be compared with the file (the file is missing)"]
    path = Path(src)
    label = f"evidence {eid}"
    if e.get("source_type") == "sendgrid-activity-json":
        return activity_json.verify_file(con, e, path, label)
    comp = _compression(path)
    delim, encoding = e.get("delimiter") or ",", e.get("encoding") or "utf-8"
    cannot = f"evidence {eid}: its records cannot be compared with the file"
    if encoding not in ENCODINGS or len(delim) != 1:
        return [f"{cannot} (the manifest records no delimiter or encoding this version reads)"]
    try:
        header, _breaks = read_header(path, comp, delim, encoding, label)
    except IntakeError:
        return [f"{cannot}: its header line no longer reads as a CSV header"]
    if header != list(e.get("header") or []):
        return [f"evidence {eid}: the header line of the file is not the one the manifest records"]
    stg, rej, rejscan = f"_vstg_{eid}", f"_vrej_{eid}", f"_vrejscan_{eid}"
    tmp = None
    source, read_comp = path, comp
    try:
        for t in (stg, rej, rejscan):
            con.execute(f"DROP TABLE IF EXISTS {t}")
        if encoding in TRANSCODED:   # a UTF-8 copy outside the case, in the folder SQL may use, removed below
            tmp = Path(tempfile.mkdtemp(prefix="valkyrie-verify-", dir=getattr(case, "verify_tmp", None)))
            source, read_comp = _transcode(path, comp, encoding, tmp, label), "none"
        try:
            _read_csv_table(con, stg, rej, rejscan, source, read_comp, len(header), delim, ENCODINGS[encoding],
                            temp=True, alias_dir=getattr(case, "verify_tmp", None))
        except IntakeError:
            return [f"{cannot}: the file can no longer be read"]
        except Exception as x:
            raise_if_interrupted(x)
            return [f"{cannot}: DuckDB could not read the CSV again ({type(x).__name__})"]
        differ, in_file, stored = con.execute(f"""
            SELECT count(*) FILTER (WHERE s.row_sha256 IS DISTINCT FROM v.h), count(v.ord), count(s.ordinal)
            FROM (SELECT t.rowid + 1 AS ord, sha256(CAST({_raw_sql(header)} AS VARCHAR)) AS h FROM {stg} t) v
                 FULL JOIN (SELECT ordinal, row_sha256 FROM sg_event WHERE evidence_id = ?) s ON s.ordinal = v.ord""",
            [eid]).fetchone()
        a = f"SELECT column_idx, error_type, csv_line, count(*) AS n FROM {rej} GROUP BY ALL"
        b = (f"SELECT column_idx, error_type, csv_line, count(*) AS n FROM sg_reject WHERE evidence_id = {int(eid)} "
             f"GROUP BY ALL")
        rdiff = con.execute(f"SELECT (SELECT count(*) FROM (({a}) EXCEPT ({b}))), "
                            f"(SELECT count(*) FROM (({b}) EXCEPT ({a})))").fetchone()
    finally:
        for t in (stg, rej, rejscan):
            try:
                con.execute(f"DROP TABLE IF EXISTS {t}")
            except Exception:
                pass
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
    out = []
    if differ:
        out.append(f"evidence {eid}: {differ:,} stored record(s) are not the records its file gives (the file gives "
                   f"{in_file:,} records, the store holds {stored:,}; compared by record number and row_sha256)")
    if rdiff[0] or rdiff[1]:
        out.append(f"evidence {eid}: the stored rejected records are not the ones its file gives ({rdiff[0]:,} "
                   f"kind(s) of rejected line of the file are not stored so, {rdiff[1]:,} stored are not in the "
                   f"file)")
    return out


def _ingest_activity_csv(con, path: Path, comp: str, eid: int, sha: str, lines: dict, opts: dict, label) -> dict:
    delim = opts.get("delimiter") or ","
    encoding = opts.get("encoding") or "utf-8"
    if len(delim) != 1:
        raise IntakeError("--delimiter must be a single character")
    if encoding not in ENCODINGS:
        raise IntakeError(f"--encoding must be one of {', '.join(ENCODINGS)}")
    header, header_breaks = read_header(path, comp, delim, encoding, label)
    problems = header_problems(header)
    if problems:
        raise IntakeError(f"{label}: the first line does not look like a header ({'; '.join(problems)}). If the "
                          f"file was split or trimmed, put the original header line back on a copy and intake that.")
    if "_columns_seen" in opts:
        opts["_columns_seen"].update(header)
    overrides = opts.get("overrides") or {}
    if opts.get("map_lenient"):   # zip members: a --map applies to the members that have the column
        overrides = {c: f for c, f in overrides.items() if c in header}
    try:
        mapping, notes, duplicates = map_columns(header, overrides)
    except ValueError as e:
        # The columns are named only when the first line reads as a header (a line of text is not echoed).
        raise IntakeError(f"{label}: {e}" + (f"; the columns are {_header_shown(header)}"
                                             if any(c not in header for c in overrides) else "")) from None
    if "ts" not in mapping:
        raise IntakeError(f"{label}: no timestamp column found among {_header_shown(header, overrides)}; name it "
                          f"with --map COLUMN=ts")
    tz = check_tz(con, opts.get("assume_tz") or "UTC")
    fmt = check_ts_format(con, opts.get("ts_format"))
    bounds = plausible_range()
    n = len(header)
    ts_idx = mapping["ts"][1]
    reader = ENCODINGS[encoding]
    stg, rej, rejscan, rmap = f"_stg_{eid}", f"_rej_{eid}", f"_rejscan_{eid}", f"_rejmap_{eid}"
    temp = (stg, rej, rejscan, rmap)
    for t in temp:
        con.execute(f"DROP TABLE IF EXISTS {t}")
    source, read_comp, transcoded = path, comp, None
    if encoding in TRANSCODED:
        transcoded = source = _transcode(path, comp, encoding, opts["_work_dir"], label)
        read_comp = "none"
    try:
        _read_csv_table(con, stg, rej, rejscan, source, read_comp, n, delim, reader, alias_dir=opts.get("_work_dir"))
    except IntakeError:
        raise
    except Exception as e:
        for t in temp:
            con.execute(f"DROP TABLE IF EXISTS {t}")
        raise_if_interrupted(e)   # a signal, not a property of the file: the member is not recorded as not parsed
        raise IntakeError(f"{label}: DuckDB could not read the CSV: {str(e).splitlines()[0]}") from None
    finally:
        if transcoded is not None and transcoded.exists():
            transcoded.unlink()
    try:
        parsed = con.execute(f"SELECT count(*) FROM {stg}").fetchone()[0]
        rejects = con.execute(f"""SELECT line, list(DISTINCT error_type ORDER BY error_type), first(csv_line)
                                  FROM {rej} GROUP BY line ORDER BY line""").fetchall()
        acc = _account_lines(con, stg, n, ts_idx, delim, header_breaks, parsed, rejects, lines, tz, fmt, bounds)
        invalid = [r for r in rejects if "INVALID ENCODING" in (r[1] or [])]
        if invalid and reader == "utf-8" and not opts.get("encoding_explicit"):
            first = acc["rej_map"].get(invalid[0][0]) or invalid[0][0]
            raise IntakeError(
                f"{label}: {len(invalid):,} record(s) are not valid UTF-8 (the first at line {first:,}). The file was "
                f"probably re-saved by Excel or another Windows program. Nothing was stored. Re-run with "
                f"--encoding cp1252 (Windows Western European) or --encoding latin-1; to read it as UTF-8 anyway and "
                f"keep those records as rejected, re-run with --encoding utf-8.")
        unaccounted = acc["unaccounted"]
        if unaccounted and not opts.get("accept_unaccounted_lines"):
            raise IntakeError(f"{label}: {_unaccounted_message(acc, parsed, len(rejects), header[ts_idx], len(invalid))}"
                              f" Counts, "
                              f"the export-cap check and the time edges could be wrong, so nothing was stored. "
                              f"Inspect the file (line numbers are physical lines, header = line 1); to store what "
                              f"parses anyway, re-run with --accept-unaccounted-lines.")
        con.execute(f"CREATE TEMP TABLE {rmap} (dline BIGINT, pline BIGINT)")
        placed = list(acc["rej_map"].values())
        if None in placed or len(set(placed)) != len(placed):   # could not place every record: keep DuckDB's
            acc["rej_map"], acc["line_basis"] = {}, "parser"
        pairs = [(d, pl) for d, pl in acc["rej_map"].items() if pl is not None]
        if pairs:
            con.executemany(f"INSERT INTO {rmap} VALUES (?, ?)", pairs)
        tscol = f"t.c{ts_idx}"
        parse = ts_parse_sql(tscol, tz, fmt)
        fields = [f for f in ALIASES if f != "ts"]
        exprs = {f: _field_expr(f, mapping[f][1] if f in mapping else None) for f in fields}
        raw = _raw_sql(header)
        inner = f"""
            SELECT t.rowid + 1 AS ord, {raw} AS raw, {tscol} AS ts_raw, {parse} AS ts_p,
                   {exprs['event']} AS event, {exprs['message_id']} AS message_id,
                   {exprs['recv_message_id']} AS recv_message_id,
                   {exprs['api_key_id']} AS api_key_id, {exprs['credential_id']} AS credential_id,
                   {exprs['email']} AS email, {exprs['from_addr']} AS from_addr, {exprs['subject']} AS subject,
                   {exprs['originating_ip']} AS originating_ip, {exprs['outbound_ip']} AS outbound_ip,
                   {exprs['outbound_ip_type']} AS outbound_ip_type, {exprs['reason']} AS reason,
                   {exprs['url']} AS url, {exprs['mx']} AS mx, {exprs['attempt']} AS attempt,
                   {exprs['asm_group_id']} AS asm_group_id, {exprs['template_id']} AS template_id,
                   {exprs['category']} AS category, {exprs['subuser']} AS subuser,
                   {exprs['user_agent']} AS user_agent
            FROM {stg} t"""
        mid = f"SELECT *, {_ts_bound('ts_p', bounds)} AS ts_utc FROM ({inner})"
        select = f"""
            SELECT {eid}, s.ord,
                   sha256({_lit(sha + ':')} || CAST(s.ord AS VARCHAR)),
                   sha256(CAST(s.raw AS VARCHAR)),
                   s.ts_raw, s.ts_utc, {ts_precision_sql('s.ts_raw', 's.ts_utc', fmt)},
                   {ts_assumed_sql('s.ts_raw', 's.ts_utc', fmt)},
                   s.event, s.message_id,
                   {MSG_ROOT_SQL.format(m='s.message_id')},
                   s.recv_message_id, s.api_key_id, s.credential_id, s.email,
                   {EMAIL_DOMAIN_SQL.format(e='s.email')},
                   s.from_addr, s.subject, s.originating_ip, s.outbound_ip, s.outbound_ip_type, s.reason, s.url,
                   {URL_DOMAIN_SQL.format(u='s.url')},
                   s.mx, s.attempt, s.asm_group_id, s.template_id, s.category, s.subuser, s.user_agent, s.raw
            FROM ({mid}) s"""
        con.execute("BEGIN TRANSACTION")
        try:
            con.execute(f"INSERT INTO sg_event {select}")
            con.execute(f"INSERT INTO sg_reject SELECT {eid}, coalesce(m.pline, r.line), r.column_idx, "
                        f"r.column_name, r.error_type, r.error_message, r.csv_line FROM {rej} r "
                        f"LEFT JOIN {rmap} m ON m.dline = r.line")
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
    finally:
        for t in temp:
            con.execute(f"DROP TABLE IF EXISTS {t}")
    unset, implausible, lo, hi = con.execute(
        f"""SELECT count(*) FILTER (WHERE ts_utc IS NULL),
                   count(*) FILTER (WHERE ts_utc IS NULL AND ({ts_parse_sql('ts_raw', tz, fmt)}) IS NOT NULL),
                   strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%S.%fZ'), strftime(max(ts_utc), '%Y-%m-%dT%H:%M:%S.%fZ')
            FROM sg_event WHERE evidence_id = ?""", [eid]).fetchone()
    return {
        "delimiter": delim,
        "encoding": encoding,
        "assume_tz": tz,
        "ts_format": fmt,
        "header": header,
        "column_map": {f: col for f, (col, _) in mapping.items()},
        "column_positions": {f: idx for f, (_, idx) in mapping.items()},
        "column_notes": notes,
        "duplicate_header_names": duplicates,
        "fields_not_in_export": sorted(f for f in ALIASES if f not in mapping),
        "key_fields_not_in_export": [f for f in KEY_FIELDS if f not in mapping],
        "records_parsed": parsed,
        "records_rejected": len(rejects),
        "records_rejected_invalid_encoding": len(invalid),
        "reject_line_numbers": ("lines as the parser counts them (header = 1, a record spanning several lines "
                                "counts once), because physical lines could not be placed"
                                if acc.get("line_basis") == "parser" else
                                "physical lines (header = line 1)" if acc["exact"] else
                                "physical lines, approximate after the first record the accounting could not "
                                "place"),
        "lines_unaccounted": unaccounted,
        "records_upper_bound": parsed + len(rejects) + unaccounted,
        "line_accounting": acc["summary"],
        "ts_unparsed": unset - implausible,
        "ts_implausible": implausible,
        "ts_plausible_range": {"from_utc": f"{bounds[0]:%Y-%m-%dT%H:%M:%SZ}",
                               "to_utc": f"{bounds[1]:%Y-%m-%dT%H:%M:%SZ}"},
        "ts_min_utc": lo,
        "ts_max_utc": hi,
    }


def _account_lines(con, stg: str, n: int, ts_idx: int, delim: str, header_breaks: int, parsed: int, rejects,
                   lines: dict, tz: str, fmt, bounds) -> dict:
    """Account for every physical line of the file. See the module docstring."""
    term = "\r" if lines["line_mode"] == "cr" else "\n"
    ch = "chr(13)" if term == "\r" else "chr(10)"
    breaks = " + ".join(f"coalesce(length(c{i}) - length(replace(c{i}, {ch}, '')), 0)" for i in range(n))
    values = "list_filter([" + ", ".join(f"c{i}" for i in range(n)) + f"], x -> x IS NOT NULL AND contains(x, {ch}))"
    candidates = []   # (kind, key, line offset from the record's first line, token)
    parsed_breaks: dict[int, int] = {}
    e_parsed = blank_in_parsed = 0
    cur = con.execute(f"SELECT ord, b, {values} FROM (SELECT rowid + 1 AS ord, {breaks} AS b, * FROM {stg}) "
                      f"WHERE b > 0 ORDER BY ord") if parsed else None
    while cur is not None:
        batch = cur.fetchmany(10_000)
        if not batch:
            break
        for ordinal, b, multi in batch:   # only the values that span lines, in column order
            parsed_breaks[ordinal] = int(b)
            e_parsed += int(b)
            offset = 0
            for v in multi:
                segs = v.split(term)
                blank_in_parsed += sum(1 for s in segs[1:-1] if _blank(s, term))
                for j, seg in enumerate(segs[1:], 1):
                    tok = _record_start_token(seg, delim, ts_idx)
                    if tok is not None:
                        candidates.append(("parsed", ordinal, offset + j, tok))
                offset += len(segs) - 1
    rej_breaks: dict[int, int] = {}
    e_rejected = blank_in_rejected = truncated = 0
    for dline, _errors, text in rejects:
        t = text or ""
        if len(t) >= REJECT_TEXT_LIMIT:
            truncated += 1
        body = _strip_terminator(t.lstrip("\r\n"))
        segs = body.split(term)
        rej_breaks[dline] = len(segs) - 1
        e_rejected += len(segs) - 1
        blank_in_rejected += sum(1 for s in segs[1:] if _blank(s, term))
        for j, seg in enumerate(segs[1:], 1):
            tok = _record_start_token(seg, delim, ts_idx)
            if tok is not None:
                candidates.append(("rejected", dline, j, tok))
    suspects = []
    if candidates:
        toks = sorted({c[3] for c in candidates})
        expr = _ts_bound(ts_parse_sql("tok", tz, fmt), bounds)
        good = {t for t, ok in con.execute(f"SELECT tok, ({expr}) IS NOT NULL FROM (SELECT unnest(?::VARCHAR[]) AS tok)",
                                           [toks]).fetchall() if ok}
        suspects = [c for c in candidates if c[3] in good]
    rej_map, ord_map, exact = _physical_lines(
        header_breaks, lines.get("_blank_positions", []), parsed, parsed_breaks, rej_breaks,
        {c[1] for c in suspects if c[0] == "parsed"})
    exact = exact and lines.get("_blank_positions_complete", True) and not truncated
    blank_between = lines["blank_lines"] - blank_in_parsed - blank_in_rejected
    accounted = (1 + header_breaks) + parsed + e_parsed + len(rejects) + e_rejected + blank_between
    residual = lines["lines"] - accounted
    suspect_lines = []
    for kind, key, offset, _tok in suspects:
        start = (ord_map if kind == "parsed" else rej_map).get(key)
        suspect_lines.append(start + offset if start is not None else None)
    summary = {
        "physical_lines": lines["lines"],
        "header_lines": 1 + header_breaks,
        "parsed_record_lines": parsed + e_parsed,
        "rejected_record_lines": len(rejects) + e_rejected,
        "blank_lines_between_records": blank_between,
        "residual": residual,
        "rejected_text_truncated": truncated,
        "suspected_swallowed_records": len(suspects),
        "suspected_swallowed_lines": [x for x in suspect_lines if x is not None][:MAX_EXAMPLES],
        "suspected_swallowed_in": sorted({("parsed record #%d" % k) if kind == "parsed" else
                                          ("rejected record at line %s" % rej_map.get(k))
                                          for kind, k, _o, _t in suspects})[:MAX_EXAMPLES],
    }
    return {"unaccounted": abs(residual) + len(suspects), "summary": summary, "rej_map": rej_map, "exact": exact,
            "residual": residual, "truncated": truncated, "suspects": suspect_lines}


def _unaccounted_message(acc: dict, parsed: int, rejected: int, ts_column: str, invalid: int = 0) -> str:
    parts = []
    s = acc["summary"]
    if s["suspected_swallowed_records"]:
        where = [x for x in acc["suspects"] if x is not None]
        at = f", the first at line {min(where):,}" if where else ""
        parts.append(f"{s['suspected_swallowed_records']:,} line(s) inside a value look like the start of a separate "
                     f"record (a timestamp in the '{ts_column}' column followed by the delimiter){at}, in "
                     f"{', '.join(s['suspected_swallowed_in'][:3])}. An unclosed quote probably merged those records "
                     f"into another one.")
    r = acc["residual"]
    if r > 0:
        if invalid:
            why = (f" {invalid:,} rejected record(s) are not valid UTF-8, and the parser's copy of such a record can "
                   f"lose line breaks next to the invalid bytes, so its lines cannot be counted. If the file is not "
                   f"UTF-8, re-run with --encoding cp1252 (or latin-1).")
        elif acc["truncated"]:
            why = (f" The text of {acc['truncated']:,} rejected record(s) was cut at {REJECT_TEXT_LIMIT:,} characters "
                   f"by the parser, so the lines inside them cannot be counted; records were probably swallowed by "
                   f"an unclosed quote.")
        else:
            why = " Records were probably swallowed by an unclosed quote."
        parts.append(f"{r:,} line(s) of the file are not accounted for by the header, the {parsed:,} parsed and "
                     f"{rejected:,} rejected record(s) and the blank lines.{why}")
    elif r < 0:
        parts.append(f"The parsed and rejected records account for {-r:,} more line(s) than the file has (the parser "
                     f"split some lines differently, for example at a bare carriage return).")
    return " ".join(parts)


def _stats_hint(data) -> str | None:
    """aggregated_by recorded in a wrapper around the response (for example the request URL), if any."""
    if not isinstance(data, dict):
        return None
    v = data.get("aggregated_by")
    if isinstance(v, str) and v.lower() in ("day", "week", "month"):
        return v.lower()
    for v in data.values():
        if isinstance(v, str):
            m = re.search(r"aggregated_by=(day|week|month)\b", v, re.IGNORECASE)
            if m:
                return m.group(1).lower()
    return None


def read_stats(path: Path, comp: str, label) -> tuple[dict, list, int, str | None]:
    """A Stats API file as intake reads it: ({(day, scope type, scope name, metric): [every value read]}, the date
    of each element, the number of values read, the aggregated_by named in a wrapper). A .gz file is read through
    the same limits as any other gzip stream (--max-uncompressed-gb and the ratio limit)."""
    buf = bytearray()
    try:
        for chunk in (_gzip_chunks(path, label) if comp == "gzip" else _file_chunks(path)):
            buf += chunk
            if len(buf) > MAX_JSON_BYTES:
                break
    except (OSError, EOFError, zlib.error) as e:
        raise IntakeError(f"{label}: cannot read ({e})") from None
    raw = bytes(buf)
    if len(raw) > MAX_JSON_BYTES:
        raise IntakeError(f"{label}: larger than {MAX_JSON_BYTES:,} bytes")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise IntakeError(f"{label}: not valid UTF-8 JSON ({e})") from None
    except RecursionError:
        raise IntakeError(f"{label}: the JSON is nested too deeply to be a Stats API response") from None
    if isinstance(data, dict) and "errors" in data:
        from valkyrie_ir.sendgrid import privacy
        raise IntakeError(f"{label}: the API returned an error body, not statistics: "
                          f"{privacy.mask_evidence_text(str(data), limit=300)}")
    hint = _stats_hint(data)
    if isinstance(data, dict) and isinstance(data.get("stats"), list) and "date" in data:
        data = [data]
    if not isinstance(data, list):
        raise IntakeError(f"{label}: expected a JSON list of {{date, stats}} objects (a Stats API response)")
    values: dict[tuple, list[int]] = {}
    dates = []
    read = 0
    for i, day in enumerate(data):
        if not isinstance(day, dict) or "date" not in day or not isinstance(day.get("stats"), list):
            raise IntakeError(f"{label}: element {i} is not a {{date, stats}} object")
        try:
            d = datetime.strptime(str(day["date"])[:10], "%Y-%m-%d").date()
        except ValueError:
            raise IntakeError(f"{label}: element {i} has an unreadable date") from None
        dates.append(d)
        for s in day["stats"]:
            metrics = s.get("metrics") if isinstance(s, dict) else None
            if not isinstance(metrics, dict):
                raise IntakeError(f"{label}: element {i} has a stats entry without metrics")
            scope_type = str(s.get("type") or "global")
            scope_name = str(s.get("name") or "")
            for k, v in metrics.items():
                if isinstance(v, bool) or not isinstance(v, (int, float)) or \
                        (isinstance(v, float) and (not math.isfinite(v) or v != int(v))):
                    raise IntakeError(f"{label}: a metric on {d} (element {i}) is not a whole number")
                v = int(v)
                if not INT64[0] <= v < INT64[1]:
                    raise IntakeError(f"{label}: a metric on {d} (element {i}) is out of range")
                values.setdefault((d, scope_type, scope_name, str(k)), []).append(v)
                read += 1
    return values, dates, read, hint


def verify_stats_rows(con, case: Case, e: dict) -> list[str]:
    """'verify' for the sg_stats rows of one parsed Stats API file: the file is read again as intake reads it, and
    every (day, scope, metric, value) it gives is compared with the stored rows."""
    eid = e["evidence_id"]
    src = case.resolve(e.get("extracted_path") or e.get("realpath"))
    if src is None or not Path(src).is_file():
        return [f"evidence {eid}: its statistics values cannot be compared with the file (the file is missing)"]
    try:
        values, _dates, _read, _hint = read_stats(Path(src), _compression(Path(src)), e["path"])
    except IntakeError:
        return [f"evidence {eid}: its statistics values cannot be compared with the file (the file no longer reads "
                f"as a Stats API response)"]
    want = {(d, st, sn, m): max(vs) for (d, st, sn, m), vs in values.items()}
    have: dict[tuple, int] = {}
    repeated = 0
    for d, st, sn, m, v in con.execute("SELECT day, scope_type, scope_name, metric, value FROM sg_stats "
                                        "WHERE evidence_id = ?", [eid]).fetchall():
        k = (d, st, sn, m)
        repeated += k in have
        have[k] = v
    out = []
    if len(have) + repeated != e.get("stats_rows", 0):
        out.append(f"evidence {eid} has {len(have) + repeated:,} statistics values, manifest says "
                   f"{e.get('stats_rows', 0)}")
    differ = sum(1 for k, v in want.items() if k in have and have[k] != v)
    missing = sum(1 for k in want if k not in have)
    extra = sum(1 for k in have if k not in want) + repeated
    if differ or missing or extra:
        out.append(f"evidence {eid}: the stored statistics values are not the ones its file gives ({differ:,} with "
                   f"another value, {missing:,} missing, {extra:,} that the file does not give)")
    return out


def _ingest_stats(con, path: Path, comp: str, eid: int, opts: dict, label) -> dict:
    """GET /v3/stats or /v3/subusers/stats response bodies: [{date, stats: [{type?, name?, metrics: {...}}]}].

    A day, scope and metric repeated inside one file (for example two pulls joined with jq) is never added up: the
    store keeps the highest value and the manifest lists every value read (stats_repeats).
    """
    values, dates, read, hint = read_stats(path, comp, label)
    rows = [(eid, d, st, sn, m, max(vs)) for (d, st, sn, m), vs in values.items()]
    repeats = [{"day": str(d), "scope": st + (f":{sn}" if sn else ""), "metric": m, "values": vs, "stored": max(vs)}
               for (d, st, sn, m), vs in values.items() if len(vs) > 1]
    if rows:
        con.execute("BEGIN TRANSACTION")
        try:
            con.executemany("INSERT INTO sg_stats VALUES (?, ?, ?, ?, ?, ?)", rows)
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
    uniq = sorted(set(dates))
    steps = sorted({(b - a).days for a, b in zip(uniq, uniq[1:])})
    given = opts.get("aggregated_by")
    detected, how = None, None
    if hint in ("week", "month"):
        detected, how = hint, "named in the file"
    elif steps and all(s % 7 == 0 for s in steps):
        detected, how = "week", "dates are whole weeks apart"
    elif steps and all(28 <= s <= 31 for s in steps):
        detected, how = "month", "dates are a month apart"
    elif hint == "day" or (steps and min(steps) == 1):
        detected, how = "day", "named in the file" if hint == "day" else "dates are one day apart"
    if given:
        agg, basis = given, "--aggregated-by"
    elif detected:
        agg, basis = detected, f"detected: {how}"
    else:
        agg, basis = "day", "assumed (not given and not detectable from the file)"
    return {"stats_rows": len(rows), "stats_values_read": read, "days": len(uniq),
            "stats_repeated_values": read - len(rows), "stats_repeats": repeats[:200],
            "aggregated_by": agg, "aggregated_by_basis": basis, "aggregated_by_detected": detected,
            "date_steps_days": steps}
