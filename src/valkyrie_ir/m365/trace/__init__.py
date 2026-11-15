"""The message trace shapes of ``--source exo-message-trace``: recognition, reading and the columns, field states and
identity observations of each row.

**Shapes** (design section 5.1; ``knowledge/m365/shapes.json`` gives each its status). One is read:

- ``trace.eac_enhanced_csv``: the Enhanced summary report of the modern EAC message trace, a downloadable CSV file.
  The EAC page (EAC_URL, "Enhanced summary reports") lists its columns: ``origin_timestamp``, ``sender_address``,
  ``Recipient_status``, ``message_subject``, ``total_bytes``, ``message_id``, ``network_message_id``,
  ``original_client_ip``, ``directionality``, ``connector_id`` and ``delivery_priority`` (ENHANCED_COLUMNS, written
  as the page writes them). Column names are compared without regard to letter case (the page writes
  ``Recipient_status`` and every other name in lower case). A file is recognized by ``origin_timestamp`` and
  ``Recipient_status`` together (the page marks ``origin_timestamp`` and ``delivery_priority`` as available only in
  this report; assumption: no page gives a rule), or stated with ``--shape``; a documented column the file lacks is
  ``not_in_export`` for every row, never a refusal.

The other four have no parser (NO_PARSER) and a file of one of them is refused with its reason: no checked page gives
the columns of ``Get-MessageTraceV2`` or ``Get-MessageTraceDetailV2`` output (the cmdlet pages, V2_URL and
DETAIL_URL, list parameters and name two output properties in prose, ``Received`` and ``RecipientAddress``), the EAC
page names the fields the Summary report shows on screen (Date, Sender, Recipient, Subject, Status) and says its
columns can be customized, not the headers of its exported CSV, and its list for the Extended report names no time
column, says the report "Includes the same information as the extended summary report", heads the list "the
**Enhanced report** CSV file", and marks ``origin_timestamp`` as available only in the Enhanced summary report, so
the Extended report's column set is not one reading.

**Rows.** Every CSV row is one record, kept as written (``raw``: its cells by column name). A row with more or fewer
cells than the header is rejected with its line; a row equal to the header starts a new part (another report joined
to the file); blank lines are counted.

**Time** (valkyrie_ir.timemodel). ``origin_timestamp`` is "The date and time the service initially received the
message, displayed using the configured UTC time zone", and the time zone chosen in the EAC "Applies to your query
inputs and query results", so a value without an offset is in a zone the file does not record: it is placed in UTC
by ``--assume-tz`` (default UTC), with ``ts_basis`` ``assumed`` and ``ts_assumed_tz`` true, and the entry says so; a
value with ``Z`` or an offset gets ``offset_in_value``. The value's layout is on no checked page: ISO 8601 with ``T``
or a space between date and time is read (assumption); any other layout (M/D/YYYY, for example) is
``unparseable``, never guessed. ``ts_role`` is ``occurred``: the receipt of the message is the event the row records.

**Recipients.** ``Recipient_status`` holds "all the recipients and the corresponding status for each, in the format:
<email address>##<status>"; the page shows no separator between recipients, and a status holds commas ("Receive,
Send"), so a cell is split only when it holds exactly one ``##``: one recipient and its status. Any other cell is
kept as written and counted (``recipients_not_split``), and no recipient address is read from it.

**Identity observations** (valkyrie_ir.identity), all of key type ``smtp_address``: ``sender_address`` (role
``sender``, subject ``sender``) and the recipient of a split ``Recipient_status`` (role ``recipient``, subject
``recipient[0]``). Addresses are personal data: they are stored in the case's store, and what intake prints and
records in the manifest counts them, never shows them (design section 8).

**Tenants.** No column of the Enhanced summary report names the organization (``tenant_id`` is on the Extended
report's list), so its rows name no tenant.

Messages name lines and columns, never a cell's text, which is untrusted. Pure Python: no DuckDB.
"""

import csv
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from valkyrie_ir import fields, identity, textio, timemodel

SOURCE = "exo-message-trace"
ENHANCED = "trace.eac_enhanced_csv"
SHAPES = (ENHANCED,)
NO_PARSER = {
    "trace.v2_csv": "no checked page gives the columns of Get-MessageTraceV2 output (its page lists parameters and "
                    "names the output properties Received and RecipientAddress only in prose)",
    "trace.detail_v2_csv": "no checked page gives the columns of Get-MessageTraceDetailV2 output",
    "trace.eac_summary_csv": "the EAC page names the fields the Summary report shows on screen and says its columns "
                             "can be customized, not the headers of the CSV it exports",
    "trace.eac_extended_csv": "the EAC page's list for the Extended report names no time column, is headed as the "
                              "Enhanced report's CSV file, and says the report includes the information of another "
                              "report, so its column set is not one reading",
}
ALL_SHAPES = ("trace.v2_csv", "trace.detail_v2_csv", "trace.eac_summary_csv", ENHANCED, "trace.eac_extended_csv")
SHAPE_VERSION = 1
COLLECTORS = {ENHANCED: "eac"}
RECOGNIZED = "recognized"
STATED = "stated by analyst, not reproduced"
TABLE = "m365_trace"
EAC_URL = "https://learn.microsoft.com/exchange/monitoring/trace-an-email-message/message-trace-modern-eac"
V2_URL = "https://learn.microsoft.com/powershell/module/exchangepowershell/get-messagetracev2"
DETAIL_URL = "https://learn.microsoft.com/powershell/module/exchangepowershell/get-messagetracedetailv2"
TS_ROLE = "occurred"
# The columns of the Enhanced summary report as the EAC page lists them (checked 2026-11-15)
ENHANCED_COLUMNS = ("origin_timestamp", "sender_address", "Recipient_status", "message_subject", "total_bytes",
                    "message_id", "network_message_id", "original_client_ip", "directionality", "connector_id",
                    "delivery_priority")
# The columns that recognize the report (module docstring), compared in lower case
SIGNATURE = ("origin_timestamp", "recipient_status")
# Columns of the Extended report's list: a header that holds one is named in the refusal
EXTENDED_HINTS = ("event_id", "internal_message_id", "source_context", "server_hostname", "related_recipient_address")
_TIME = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2})(?::([0-9]{2})(\.[0-9]{1,9})?)?"
                   r"(Z|[+-][0-9]{2}:?[0-9]{2})?$")

F = fields.FieldSpec
FIELD_MAP = fields.FieldMap("trace.eac_enhanced", (
    F("origin_timestamp", "origin_timestamp", "time", ts_role=TS_ROLE),
    F("sender_address", "sender_address", "identity", role="sender"),
    F("recipient_status", "Recipient_status", "identity", role="recipient", multi=True),
    F("message_subject", "message_subject", "other"),
    F("total_bytes", "total_bytes", "other"),
    F("message_id", "message_id", "other"),
    F("network_message_id", "network_message_id", "other"),
    F("original_client_ip", "original_client_ip", "ip", role="sender"),
    F("directionality", "directionality", "other"),
    F("connector_id", "connector_id", "other"),
    F("delivery_priority", "delivery_priority", "other"),
)).check()
# The fields the coverage model needs (design section 6.5): intake lists those that are not populated everywhere
COVERAGE_FIELDS = ("origin_timestamp", "sender_address", "recipient_status", "network_message_id", "message_id")

# The stored columns of m365_trace after the record contract, in table order (design section 6.4)
COLUMNS = (
    ("line", "BIGINT"), ("part", "BIGINT"), ("round", "BIGINT"),
    ("message_trace_id", "VARCHAR"), ("internet_message_id", "VARCHAR"),
    *timemodel.TS_COLUMNS,
    ("sender_raw", "VARCHAR"), ("recipient_raw", "VARCHAR"), ("recipient_address", "VARCHAR"),
    ("status", "VARCHAR"), ("recipient_count", "BIGINT"), ("from_ip_raw", "VARCHAR"), ("from_ip", "VARCHAR"),
    ("to_ip", "VARCHAR"), ("direction", "VARCHAR"), ("connector_id", "VARCHAR"), ("total_bytes", "BIGINT"),
    ("raw", "JSON"),
)
DERIVED = tuple(c for c, _ in COLUMNS if c not in ("line", "part", "raw"))


class TraceError(ValueError):
    """A file the message trace reader refuses; the message says where and why, never a cell's text."""


@dataclass
class Row:
    line: int
    part: int
    cells: dict
    reject: tuple | None = None


@dataclass
class Derived:
    columns: dict
    states: dict
    observations: list = field(default_factory=list)
    recipients_not_split: bool = False
    time_assumed: bool = False


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def row_sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def record_id(evidence_sha256: str, ordinal: int) -> str:
    return hashlib.sha256(f"{evidence_sha256}:{ordinal}".encode()).hexdigest()


# ----- recognition ---------------------------------------------------------------------------------------------

def shape_of(header: list, stated: str | None) -> tuple[str, str]:
    """(shape, collector_basis) of a CSV with this header (module docstring); raises TraceError."""
    if stated is not None and stated in NO_PARSER:
        raise TraceError(f"--shape {stated}: no parser in this version reads that shape ({NO_PARSER[stated]})")
    if stated is not None and stated not in SHAPES:
        raise TraceError(f"--shape {stated}: not a shape of --source {SOURCE} (it reads {', '.join(SHAPES)})")
    low = {h.lower() for h in header}
    if all(s in low for s in SIGNATURE):
        return ENHANCED, RECOGNIZED if stated is None else STATED
    if stated is not None:
        if not low & {c.lower() for c in ENHANCED_COLUMNS}:
            raise TraceError(f"--shape {stated} was given, but the header names none of the columns the EAC page "
                             f"lists for the Enhanced summary report, so the file is not read as one")
        return stated, STATED
    hint = (" Its header has columns of the Extended report's list, which has no parser (" +
            NO_PARSER["trace.eac_extended_csv"] + ").") if low & set(EXTENDED_HINTS) else ""
    raise TraceError("line 1: the header has no origin_timestamp and Recipient_status columns, so the file is not "
                     "recognized as an EAC Enhanced summary report (trace.eac_enhanced_csv), the only message trace "
                     "shape this version reads; Get-MessageTraceV2 and Get-MessageTraceDetailV2 output, the Summary "
                     "report and the Extended report have no parser, since no checked page gives their columns." + hint
                     + " Give --shape trace.eac_enhanced_csv to read the file as an Enhanced summary report")


class CsvFile:
    """The rows of a message trace CSV file, read once from byte chunks: ``header``, ``shape``,
    ``collector_basis``, ``decoding``, ``columns`` (documented column name to the file's column), then iterate for
    Row objects; ``blank_lines`` and ``header_repeats`` are counted as rows are read."""

    def __init__(self, chunks, *, encoding: str | None, stated_shape: str | None):
        from valkyrie_ir.m365 import ual
        self.decoding = textio.Decoding()
        self._lines = textio.decode_lines(chunks, encoding, decoding=self.decoding)
        self._reader = csv.reader(self._lines, strict=True)
        try:
            header = ual.next_row(self._reader, 1)
        except textio.TextError as e:
            raise TraceError(str(e)) from None
        except ual.CsvError as e:
            raise TraceError(str(e)) from None
        if not header:
            raise TraceError("the file holds no header line")
        if self._reader.line_num != 1:
            raise TraceError("line 1: a column name runs over more than one line")
        low = [h.lower() for h in header]
        dup = sorted({h for h in low if low.count(h) > 1})
        if dup:
            raise TraceError(f"line 1: {len(dup):,} column name(s) given more than once (letter case aside); the file "
                             f"is not read")
        self.header = header
        self.shape, self.collector_basis = shape_of(header, stated_shape)
        by_low = {h.lower(): h for h in header}
        self.columns = {c: by_low.get(c.lower()) for c in ENHANCED_COLUMNS}
        # whether the header shows the report itself (SIGNATURE), not only --shape
        self.signature = all(s in by_low for s in SIGNATURE)
        self.blank_lines = 0
        self.header_repeats = 0

    def __iter__(self):
        from valkyrie_ir.m365 import ual
        part = 1
        while True:
            start = self._reader.line_num + 1
            try:
                cells = ual.next_row(self._reader, start)
            except textio.TextError as e:
                raise TraceError(str(e)) from None
            except ual.CsvError as e:
                raise TraceError(str(e)) from None
            if cells is None:
                return
            if not cells:
                self.blank_lines += 1
                continue
            if cells == self.header:
                self.header_repeats += 1
                part += 1
                continue
            if len(cells) != len(self.header):
                yield Row(start, part, {"cells": cells},
                          ("cell_count", f"{len(cells):,} cell(s), the header names {len(self.header):,}"))
                continue
            yield Row(start, part, dict(zip(self.header, cells)))


# ----- one row -------------------------------------------------------------------------------------------------

def _zone(name: str):
    if name.upper() == "UTC":
        return timezone.utc
    from zoneinfo import ZoneInfo
    return ZoneInfo(name)


def check_tz(name: str) -> str:
    """The --assume-tz name, or ValueError for one that names no time zone."""
    if not isinstance(name, str) or not name:
        raise ValueError("--assume-tz: a time zone name such as UTC or Europe/Paris")
    try:
        _zone(name)
    except Exception:
        raise ValueError(f"--assume-tz {name!r} is not a time zone name") from None
    return "UTC" if name.upper() == "UTC" else name


def parse_time(raw, tz: str = "UTC") -> dict | None:
    """The time columns of an origin_timestamp value (module docstring), or None when it does not parse."""
    if not isinstance(raw, str):
        return None
    m = _TIME.fullmatch(raw.strip())
    if not m:
        return None
    y, mo, d, h, mi = (int(x) for x in m.groups()[:5])
    s = int(m.group(6) or 0)
    frac, off = m.group(7), m.group(8)
    try:
        t = datetime(y, mo, d, h, mi, s)
    except ValueError:
        return None
    if frac:
        t += timedelta(microseconds=int((frac[1:] + "000000")[:6]))
    if off and off != "Z":
        sign = 1 if off[0] == "+" else -1
        digits = off[1:].replace(":", "")
        t -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    elif not off:
        zone = _zone(tz)
        t = t.replace(tzinfo=zone).astimezone(timezone.utc).replace(tzinfo=None)
    basis = timemodel.ts_basis(offset_in_value=bool(off), utc_by_column=False, tz_assumed=not off,
                               format_stated=False)
    precision = "minute" if m.group(6) is None else "s" if not frac else "ms" if len(frac) == 4 else "subsecond"
    return {"ts_raw": raw, "ts_utc": t, "ts_precision": precision, "ts_assumed_tz": timemodel.ts_assumed_tz(basis),
            "ts_role": TS_ROLE, "ts_basis": basis}


def parse_ip(raw):
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return None
    from valkyrie_ir import ipclass
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        return None
    return ipclass.canonical(raw)


def _int(text):
    if isinstance(text, str) and text.isascii() and text.strip().isdigit() and len(text.strip()) <= 18:
        return int(text.strip())
    return None


def derive(cells: dict, columns: dict, rid: str, tz: str = "UTC", synthetic: bool = False) -> Derived:
    """The stored columns, field states and identity observations of one row. ``columns`` maps each documented
    column to the file's own column name (None when the file lacks it)."""
    cols = {c: None for c in DERIVED}
    states = {}

    def cell(name):
        col = columns.get(name)
        return fields.MISSING if col is None else cells.get(col, fields.MISSING)
    for f in FIELD_MAP.fields:
        states[f.name] = fields.classify(cell(f.source), source="csv")
    out = Derived(cols, states)

    def text(name):
        v = cell(name)
        return None if v is fields.MISSING else v
    cols["message_trace_id"] = text("network_message_id")
    cols["internet_message_id"] = text("message_id")
    cols["sender_raw"] = text("sender_address")
    cols["recipient_raw"] = text("Recipient_status")
    cols["from_ip_raw"] = text("original_client_ip")
    cols["from_ip"] = parse_ip(cols["from_ip_raw"])
    if cols["from_ip_raw"] and cols["from_ip"] is None and states["original_client_ip"] == "populated":
        states["original_client_ip"] = "unparseable"
    cols["direction"] = text("directionality")
    cols["connector_id"] = text("connector_id")
    cols["total_bytes"] = _int(text("total_bytes"))
    if cols["total_bytes"] is None and states["total_bytes"] == "populated":
        states["total_bytes"] = "unparseable"
    ts = parse_time(text("origin_timestamp"), tz)
    if ts is not None:
        cols.update(ts)
        out.time_assumed = ts["ts_assumed_tz"]
    else:
        cols["ts_raw"] = text("origin_timestamp")
        cols["ts_role"] = TS_ROLE
        if states["origin_timestamp"] == "populated":
            states["origin_timestamp"] = "unparseable"
    rs = cols["recipient_raw"]
    if states["recipient_status"] == "populated":
        if rs.count("##") == 1:
            addr, status = rs.split("##")
            cols["recipient_address"] = addr.strip() or None
            cols["status"] = status.strip() or None
            cols["recipient_count"] = 1
        else:
            out.recipients_not_split = True
    O = identity.Observation
    if states["sender_address"] == "populated" and cols["sender_raw"].strip():
        out.observations.append(O(TABLE, rid, "sender_address", "smtp_address", cols["sender_raw"], "sender",
                                  "sender", synthetic).check())
    if cols["recipient_address"]:
        out.observations.append(O(TABLE, rid, "recipient_status", "smtp_address", cols["recipient_address"],
                                  "recipient", "recipient[0]", synthetic).check())
    return out
