"""The IP intelligence pack: networks with their ASN, AS organization and country, as the analyst states them.

``--source ip-intel`` reads a CSV file the analyst supplies (shape ``ipintel.csv``), plain or ``.gz``, UTF-8 with or
without a byte order mark, whose first line is the header ``network,asn,as_org,country`` or
``network,asn,as_org,country,label``. Each later line gives one network (CIDR, IPv4 or IPv6; an address without a
prefix length is that one address), its ASN (``64496`` or ``AS64496``), the AS organization, the ISO 3166-1
alpha-2 country code and an optional label. Any of the four values after the network may be empty, but not all of
them. Every row is labeled "stated by analyst, not reproduced" (BASIS): valkyrie-ir never looks an address up, and
nothing in the case checks what the file states.

The file is taken in whole or not at all: a line that does not fit (a network that does not parse or has host bits
set, a network listed twice, an ASN out of range, a country that is not two letters, a control character, a wrong
number of cells, text that is not UTF-8) refuses the file with its line number, and nothing is stored. Messages name
the line and the column, never the cell's text, which is untrusted.

Rows go to ``ipintel_net`` (TABLE), with the store's record contract (``evidence_id``, ``ordinal``, ``record_id`` =
sha256(evidence sha256 ':' ordinal), ``row_sha256`` = sha256 of ``raw``) and ``raw``, the row's cells by header name
as canonical JSON. ``networks(con)`` reads them back and ``Networks.match(ip)`` gives the rows of the longest prefix
that holds an address, from every file that states it.

This module is the pack interface the source-type registry reads (names, get, tables, schema, tables_written) and
the intake reader of valkyrie_ir.intake (READER). It imports nothing but the standard library and valkyrie_ir's own
light modules at import time.
"""

import csv
import gzip
import hashlib
import io
import ipaddress
import json
import zlib

from valkyrie_ir import ipclass, registry

PACK_ID = "ipintel"
SOURCE = "ip-intel"
SHAPE = "ipintel.csv"
BASIS = "stated by analyst, not reproduced"
TABLE = "ipintel_net"
TABLES = (TABLE,)
RECORD_TABLES = ((TABLE, "raw"),)
SCHEMA = """
CREATE TABLE IF NOT EXISTS ipintel_net (
    evidence_id INTEGER NOT NULL,
    ordinal     BIGINT  NOT NULL,   -- the row's number among the file's networks, from 1
    record_id   VARCHAR NOT NULL,   -- sha256(evidence sha256 ':' ordinal)
    row_sha256  VARCHAR NOT NULL,   -- sha256 of raw
    line        BIGINT  NOT NULL,   -- physical line of the row in the file (header = line 1)
    network     VARCHAR NOT NULL,   -- canonical text (valkyrie_ir.ipclass.canonical_network)
    asn         BIGINT,             -- NULL where the file gives none
    as_org      VARCHAR,
    country     VARCHAR,            -- upper case
    label       VARCHAR,
    raw         JSON    NOT NULL    -- the row's cells by header name, canonical JSON
);
"""
HEADERS = (("network", "asn", "as_org", "country"), ("network", "asn", "as_org", "country", "label"))
MAX_TEXT = 256          # the longest as_org or label, in characters
MAX_ASN = 4294967295    # 32-bit ASNs (RFC 6793)
NO_INTEL = "no IP intelligence in this case"


class IpIntelError(Exception):
    """A refusal of an ip-intel file (raised as the intake driver's IntakeError by the reader)."""


# ----- the pack interface (valkyrie_ir.registry) ----------------------------------------------------------------

def _types() -> dict:
    return {s.name: s for s in registry.declared(PACK_ID)}


def names() -> tuple[str, ...]:
    return tuple(_types())


def get(name: str):
    return _types().get(name)


def tables() -> tuple[str, ...]:
    return TABLES


def schema() -> str:
    return SCHEMA


def tables_written(name: str) -> tuple[str, ...]:
    return TABLES if name in _types() else ()


# ----- parsing --------------------------------------------------------------------------------------------------

def _text_cell(value: str, line: int, column: str) -> str | None:
    if value == "":
        return None
    if len(value) > MAX_TEXT:
        raise IpIntelError(f"line {line}: {column} is longer than {MAX_TEXT} characters")
    if value != value.strip():
        raise IpIntelError(f"line {line}: {column} has white space at its start or end")
    if any(ord(c) < 32 or 127 <= ord(c) < 160 or c in "\u2028\u2029" for c in value):
        raise IpIntelError(f"line {line}: {column} holds a control character")
    return value


def _network(value: str, line: int) -> str:
    if value == "" or value != value.strip() or "%" in value:
        raise IpIntelError(f"line {line}: network is not a network in CIDR notation")
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as e:
        why = "it has host bits set" if "host bits" in str(e) else "it does not parse"
        raise IpIntelError(f"line {line}: network is not a network in CIDR notation ({why})") from None
    return ipclass.canonical_network(net)


def _asn(value: str, line: int) -> int | None:
    if value == "":
        return None
    digits = value[2:] if value[:2] in ("AS", "as", "As", "aS") else value
    if not (digits.isascii() and digits.isdigit()) or (len(digits) > 1 and digits[0] == "0"):
        raise IpIntelError(f"line {line}: asn is not an AS number (digits, optionally after AS)")
    n = int(digits)
    if n > MAX_ASN:
        raise IpIntelError(f"line {line}: asn is above {MAX_ASN:,}")
    return n


def _country(value: str, line: int) -> str | None:
    if value == "":
        return None
    if not (len(value) == 2 and value.isascii() and value.isalpha()):
        raise IpIntelError(f"line {line}: country is not a two-letter ISO 3166-1 code")
    return value.upper()


def row_columns(cells: dict, line: int) -> dict:
    """The stored columns of one row, from its cells by header name (as ``raw`` holds them)."""
    out = {"network": _network(cells.get("network", ""), line), "asn": _asn(cells.get("asn", ""), line),
           "as_org": _text_cell(cells.get("as_org", ""), line, "as_org"),
           "country": _country(cells.get("country", ""), line),
           "label": _text_cell(cells.get("label", ""), line, "label")}
    if all(out[k] is None for k in ("asn", "as_org", "country", "label")):
        raise IpIntelError(f"line {line}: the row states nothing about its network (asn, as_org, country and label "
                           f"are empty)")
    return out


def parse(data: bytes) -> dict:
    """Every row of an ip-intel file: {"header", "rows": [{"line", "cells", "columns"}], "blank_lines"}. Raises
    IpIntelError for a file that does not fit (module docstring)."""
    if b"\x00" in data:
        raise IpIntelError("the file holds NUL bytes; it is not a UTF-8 CSV file")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        line = data[:e.start].count(b"\n") + 1
        raise IpIntelError(f"line {line}: the file is not valid UTF-8") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    try:
        header = next(reader, None)
    except csv.Error:
        raise IpIntelError("line 1: the header is not a CSV line") from None
    if header is None or tuple(header) not in HEADERS:
        raise IpIntelError("line 1: the header is not 'network,asn,as_org,country' or "
                           "'network,asn,as_org,country,label' (lower case, in this order)")
    rows, blank, seen = [], 0, {}
    while True:
        start = reader.line_num + 1
        try:
            cells = next(reader, None)
        except csv.Error:
            raise IpIntelError(f"line {start}: the line is not a CSV line (an unclosed quote or a stray "
                               f"character)") from None
        if cells is None:
            break
        if reader.line_num != start:
            raise IpIntelError(f"line {start}: a value runs over more than one line")
        if not cells:
            blank += 1
            continue
        if len(cells) != len(header):
            raise IpIntelError(f"line {start}: {len(cells)} cell(s), the header names {len(header)}")
        named = dict(zip(header, cells))
        cols = row_columns(named, start)
        if cols["network"] in seen:
            raise IpIntelError(f"line {start}: the network of line {seen[cols['network']]} is listed again")
        seen[cols["network"]] = start
        rows.append({"line": start, "cells": named, "columns": cols})
    if not rows:
        raise IpIntelError("the file names no network after its header")
    return {"header": list(header), "rows": rows, "blank_lines": blank}


def raw_text(cells: dict) -> str:
    """The canonical JSON of a row's cells (``raw``)."""
    return json.dumps(cells, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_id(evidence_sha256: str, ordinal: int) -> str:
    return hashlib.sha256(f"{evidence_sha256}:{ordinal}".encode()).hexdigest()


def _read_bytes(path, comp: str, label) -> bytes:
    from valkyrie_ir import intake as driver
    if comp == "gzip":
        return b"".join(driver._gzip_chunks(path, label))
    if comp != "none":
        raise driver.IntakeError(f"{label}: a {comp} file cannot be read as --source {SOURCE}")
    with open(path, "rb") as f:
        return f.read()


def ingest(con, path, comp: str, entry: dict, label) -> dict:
    """Parse one file and store its rows; returns the entry's new keys."""
    from valkyrie_ir import intake as driver
    data = _read_bytes(path, comp, label)
    try:
        parsed = parse(data)
    except IpIntelError as e:
        raise driver.IntakeError(f"{label}: {e}; the file is not taken in, and none of its rows is stored") from None
    eid, sha = entry["evidence_id"], entry["sha256"]
    values = []
    for i, r in enumerate(parsed["rows"], 1):
        raw = raw_text(r["cells"])
        c = r["columns"]
        values.append([eid, i, record_id(sha, i), hashlib.sha256(raw.encode("utf-8")).hexdigest(), r["line"],
                       c["network"], c["asn"], c["as_org"], c["country"], c["label"], raw])
    con.executemany(f"INSERT INTO {TABLE} VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", values)
    nets = [r["columns"]["network"] for r in parsed["rows"]]
    return {"shape": SHAPE, "basis": BASIS, "store_schema": registry_schema(), "columns": parsed["header"],
            "records_parsed": len(values), "records_rejected": 0,
            "networks_ipv4": sum(1 for n in nets if ":" not in n), "networks_ipv6": sum(1 for n in nets if ":" in n),
            "rows_labeled": sum(1 for r in parsed["rows"] if r["columns"]["label"] is not None),
            "blank_lines": parsed["blank_lines"]}


def registry_schema() -> int:
    s = get(SOURCE)
    return s.store_schema if s is not None else registry.DEFAULT_STORE_SCHEMA


class _Reader:
    """What the intake driver (valkyrie_ir.intake) asks of the ip-intel source type."""

    def check_options(self, opts):
        from valkyrie_ir import intake as driver
        from valkyrie_ir.sendgrid import sources as sg
        if opts.get("source") not in names():
            raise driver.IntakeError(f"--source {opts.get('source')!r} is not a source type of the IP intelligence "
                                     f"pack")
        given = [flag for _key, flag, on in sg.GENERAL_OPTIONS if on(opts)]
        given += ["--" + k.replace("_", "-") for k in sg.PACK_OPTIONS if opts.get(k) is not None]
        if given:
            raise driver.IntakeError(f"{', '.join(given)} {'does' if len(given) == 1 else 'do'} not apply to "
                                     f"--source {SOURCE}: it reads a UTF-8 CSV with the header "
                                     f"network,asn,as_org,country[,label] and takes none of these options")

    def source(self, name):
        return get(name)

    def reads_sidecars(self, name):
        return False

    def is_sidecar(self, path):
        return False

    def redact(self, text):
        from valkyrie_ir.sendgrid import privacy
        return privacy.redact(text)

    def parse_one(self, con, path, comp, stats, entry, opts, label):
        from valkyrie_ir import intake as driver
        entry = dict(entry)
        driver._delete_rows(con, [entry["evidence_id"]])   # leftovers from an interrupted intake with the same id
        if comp == "none":
            entry["line_stats"] = {k: stats[k] for k in ("lines", "line_breaks", "line_mode", "blank_lines",
                                                         "final_newline")}
        entry.update(ingest(con, path, comp, entry, label))
        return entry

    def member_kind(self, path, opts, label):   # pragma: no cover - zip_ok is False: the driver refuses a zip
        return "none", f"a zip member cannot be read as --source {SOURCE}"

    def parse_options(self, opts):
        return {}

    def check_maps(self, entries, opts, label):
        return None


READER = _Reader()


# ----- what intake prints, and verify -----------------------------------------------------------------------------

def intake_lines(e: dict) -> list[str]:
    return [f"{e.get('records_parsed', 0):,} network(s) ({e.get('networks_ipv4', 0):,} IPv4, "
            f"{e.get('networks_ipv6', 0):,} IPv6), {e.get('rows_labeled', 0):,} with a label; {BASIS}"]


def intake_warnings(e: dict) -> tuple[list[str], list[str]]:
    notes = [f"evidence {e['evidence_id']}: the networks, ASNs, organizations and countries are {BASIS}: no "
             f"lookup was made and nothing in the case checks them"]
    if e.get("blank_lines"):
        notes.append(f"evidence {e['evidence_id']}: {e['blank_lines']:,} blank line(s) skipped")
    return [], notes


def verify_store(con, case, e: dict) -> list[str]:
    """Row count, ordinals 1 to N, record_id and row_sha256 of each row, each column derived again from ``raw``;
    then, when the evidence file still has its SHA-256, the file is parsed again and every row compared."""
    from valkyrie_ir.hashing import sha256_file
    eid = e["evidence_id"]
    rows = con.execute(f"SELECT ordinal, record_id, row_sha256, line, network, asn, as_org, country, label, "
                       f"CAST(raw AS VARCHAR) FROM {TABLE} WHERE evidence_id = ? ORDER BY ordinal", [eid]).fetchall()
    problems = []
    if len(rows) != e.get("records_parsed"):
        problems.append(f"evidence {eid} has {len(rows):,} {TABLE} rows, manifest says {e.get('records_parsed')}")
    if [r[0] for r in rows] != list(range(1, len(rows) + 1)):
        problems.append(f"evidence {eid}: the {TABLE} record numbers do not run from 1 to {len(rows):,}")
    bad = {"record_id": 0, "row_sha256": 0, "columns": 0}
    for ordinal, rid, rsha, line, *cols, raw in rows:
        if rid != record_id(e["sha256"], ordinal):
            bad["record_id"] += 1
        if rsha != hashlib.sha256(raw.encode("utf-8")).hexdigest():
            bad["row_sha256"] += 1
        try:
            c = row_columns(json.loads(raw), line)
            ok = [c["network"], c["asn"], c["as_org"], c["country"], c["label"]] == list(cols)
        except (IpIntelError, ValueError, AttributeError):
            ok = False
        if not ok:
            bad["columns"] += 1
    problems += [f"evidence {eid}: {n:,} {TABLE} row(s) fail the check of {k}" for k, n in bad.items() if n]
    path = case.resolve(e.get("path"))
    try:
        intact = path is not None and path.is_file() and sha256_file(path)[0] == e["sha256"]
    except OSError:
        intact = False
    if intact:
        from valkyrie_ir import intake as driver
        try:
            again = parse(_read_bytes(path, driver._compression(path), e["path"]))["rows"]
        except (IpIntelError, driver.IntakeError, OSError, EOFError, zlib.error, gzip.BadGzipFile) as x:
            return problems + [f"evidence {eid}: the file no longer parses as intake read it ({x})"]
        want = [(i, hashlib.sha256(raw_text(r["cells"]).encode("utf-8")).hexdigest(), r["line"], raw_text(r["cells"]),
                 *(r["columns"][k] for k in ("network", "asn", "as_org", "country", "label")))
                for i, r in enumerate(again, 1)]
        if want != [(r[0], r[2], r[3], r[9], *r[4:9]) for r in rows]:
            problems.append(f"evidence {eid}: the {TABLE} rows are not the rows the file gives when read again")
    return problems


# ----- reading the networks back ----------------------------------------------------------------------------------

class Networks:
    """The networks of every ip-intel entry of a case, for lookups by address. ``match(ip)`` gives the rows of the
    longest prefix that holds ``ip`` (several when several files state that network), each with its evidence_id and
    BASIS. The IPv4 address inside an IPv4-mapped, 6to4, Teredo or NAT64 address (ipclass.transition) is looked up
    as well, and the longer of the two prefixes wins, the IPv4 one counted at its position in the IPv6 address
    (V4_OFFSET); rows found through the IPv4 address carry ``matched_as`` (the mechanism), and on a tie the rows of
    both are given, the IPv6 network's first. Empty when the case has no such
    evidence (``present`` is then False, and ``status`` says NO_INTEL)."""

    def __init__(self, rows):
        self.rows = [dict(r) for r in rows]
        self._nets = []
        for r in self.rows:
            net = ipaddress.ip_network(r["network"], strict=True)
            self._nets.append((net.version, int(net.network_address), net.prefixlen, r))
        self.present = bool(self.rows)

    @property
    def status(self) -> str:
        return (f"{len(self.rows):,} network(s) of IP intelligence, {BASIS}" if self.present else NO_INTEL)

    def _lookup(self, version: int, value: int) -> tuple[int | None, list[dict]]:
        bits = 32 if version == 4 else 128
        hits = [(p, r) for v, first, p, r in self._nets
                if v == version and value >> (bits - p) == first >> (bits - p)]
        if not hits:
            return None, []
        best = max(p for p, _ in hits)
        return best, [dict(r, basis=BASIS) for p, r in hits if p == best]

    def match(self, ip: str) -> list[dict]:
        version, value = ipclass._parse(ip)
        best, out = self._lookup(version, value)
        t = ipclass.transition(ip)
        if t is None:
            return out
        # The IPv4 address inside a transition address is looked up too, and the longer prefix wins, an IPv4 prefix
        # counted at the position of the IPv4 address in the IPv6 one (V4_OFFSET): ::ffff:10.1.2.0/120 is 10.1.2.0/24.
        p4, rows4 = self._lookup(4, int(ipaddress.ip_address(t.ipv4)))
        if p4 is None:
            return out
        rows4 = [dict(r, matched_as=t.mechanism) for r in rows4]
        p4 += V4_OFFSET[t.mechanism]
        if best is None or p4 > best:
            return rows4
        if p4 == best:   # a tie: both statements are kept, the IPv6 network first
            return out + rows4
        return out


# The bit at which each transition mechanism (ipclass.transition) holds its IPv4 address in the IPv6 one: an IPv4
# prefix of length p there is as specific as an IPv6 prefix of length offset + p. Teredo holds the client address,
# inverted, in its last 32 bits (RFC 4380 section 4).
V4_OFFSET = {"ipv4_mapped": 96, "nat64": 96, "nat64_local": 96, "teredo": 96, "6to4": 16}


def networks(con) -> Networks:
    """The networks the store holds (none when the store has no ipintel_net table)."""
    have = con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ? AND table_schema = 'main'",
                       [TABLE]).fetchone()[0]
    if not have:
        return Networks([])
    cols = ("evidence_id", "ordinal", "record_id", "line", "network", "asn", "as_org", "country", "label")
    rows = con.execute(f"SELECT {', '.join(cols)} FROM {TABLE} ORDER BY evidence_id, ordinal").fetchall()
    return Networks(dict(zip(cols, r)) for r in rows)
