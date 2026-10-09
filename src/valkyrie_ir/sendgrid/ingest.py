"""Intake of SendGrid exports into the case store, with per-record provenance.

Nothing here writes to an evidence file. Every file is hashed before it is parsed; every parsed record keeps its
ordinal, a record id and a hash of its verbatim field values. Records DuckDB cannot parse are stored in
``sg_reject`` and counted. Line breaks that neither parsed nor rejected records account for (for example records
swallowed by an unclosed quote) stop the intake unless the analyst accepts them explicitly.
"""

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
from datetime import datetime, timezone
from pathlib import Path

from valkyrie_ir.audit import utc_now
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.sendgrid.schema import ALIASES, KEY_FIELDS, header_problems, map_columns

NULLSTR = "\x01VALKYRIE_NULL\x01"   # never matches a real field, so empty fields stay '' (present but empty)
MAX_LINE_SIZE = 16 * 1024 * 1024
MAX_JSON_BYTES = 512 * 1024 * 1024
MAX_HEADER_BYTES = 1024 * 1024
ZIP_MAX_RATIO = 1000
_TZ_NAME = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")
_GLOB_CHARS = set("*?[]{}")
ENCODINGS = {"utf-8": "utf-8", "latin-1": "latin-1", "utf-16": "utf-16"}

SOURCES = ("sendgrid-activity-csv", "sendgrid-stats-json")


class IntakeError(CaseError):
    pass


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _lit(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def parse_utc(value: str | None, label: str) -> str | None:
    """Parse an ISO 8601 instant given on the command line; naive values are taken as UTC."""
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
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ----- byte-level scans ------------------------------------------------------------------------------------------

def _scan(chunks) -> dict:
    """SHA-256 plus line-break statistics over a byte stream."""
    h = hashlib.sha256()
    size = nl = cr = blank = 0
    prev = b""
    for chunk in chunks:
        h.update(chunk)
        size += len(chunk)
        nl += chunk.count(b"\n")
        cr += chunk.count(b"\r")
        joined = prev + chunk
        blank += joined.count(b"\n\n") + joined.count(b"\n\r\n") - (prev.count(b"\n\n") + prev.count(b"\n\r\n"))
        prev = chunk[-2:]
    last = prev[-1:] if prev else b""
    mode = "lf" if nl else ("cr" if cr else "none")
    terminators = nl if mode == "lf" else cr
    terminated = last in (b"\n", b"\r")
    return {"sha256": h.hexdigest(), "size": size, "line_breaks": terminators, "line_mode": mode,
            "blank_lines": blank, "final_newline": terminated,
            "lines": terminators + (0 if terminated or size == 0 else 1)}


def _file_chunks(path: Path):
    with open(path, "rb") as f:
        yield from iter(lambda: f.read(1 << 20), b"")


def _gzip_chunks(path: Path):
    try:
        with gzip.open(path, "rb") as f:
            yield from iter(lambda: f.read(1 << 20), b"")
    except (OSError, EOFError, zlib.error) as e:
        raise IntakeError(f"{path}: the gzip stream is damaged or truncated ({e})") from None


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


def read_header(path: Path, compression: str, delimiter: str, encoding: str = "utf-8") -> tuple[list[str], int]:
    """The header cells and the number of line breaks inside them. Only the first record is decoded."""
    try:
        if compression == "gzip":
            with gzip.open(path, "rb") as f:
                raw = f.read(MAX_HEADER_BYTES)
        else:
            with open(path, "rb") as f:
                raw = f.read(MAX_HEADER_BYTES)
    except (OSError, EOFError, zlib.error) as e:
        raise IntakeError(f"{path}: cannot read the start of the file ({e})") from None
    if not raw:
        raise IntakeError(f"{path}: the file is empty")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")) and encoding != "utf-16":
        raise IntakeError(f"{path}: UTF-16 encoded; intake it with --encoding utf-16")
    if encoding == "utf-16":
        text = raw[: len(raw) - len(raw) % 2].decode("utf-16", errors="replace")
    else:
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        in_quote, end = False, None
        for i, b in enumerate(raw):
            if b == 0x22:
                in_quote = not in_quote
            elif b == 0x0A and not in_quote:
                end = i
                break
        head = raw if end is None else raw[:end]
        try:
            text = head.decode(ENCODINGS[encoding])
        except UnicodeDecodeError as e:
            raise IntakeError(f"{path}: the header line is not valid {encoding} (byte {e.start}); try "
                              f"--encoding latin-1 if the file was re-saved by Excel") from None
    try:
        header = next(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter))
    except StopIteration:
        raise IntakeError(f"{path}: the file is empty") from None
    except csv.Error as e:
        raise IntakeError(f"{path}: cannot read the CSV header ({e})") from None
    if not header or all(not h.strip() for h in header):
        raise IntakeError(f"{path}: no header row")
    return header, sum(h.count("\n") for h in header)


def check_tz(con, tz: str) -> str:
    if tz.upper() == "UTC":
        return "UTC"
    if not _TZ_NAME.match(tz):
        raise IntakeError(f"--assume-tz {tz!r} is not a time zone name")
    try:
        con.execute(f"SELECT CAST(timezone({_lit(tz)}, TIMESTAMP '2000-01-01 00:00:00') AS VARCHAR)").fetchone()
    except Exception as e:
        raise IntakeError(f"--assume-tz {tz!r} is not usable: {e}") from None
    return tz


def check_ts_format(con, fmt: str | None) -> str | None:
    if not fmt:
        return None
    try:
        con.execute("SELECT try_strptime('2000-01-01', ?)", [fmt]).fetchone()
    except Exception as e:
        raise IntakeError(f"--ts-format {fmt!r} is not a valid strptime format: {e}") from None
    return fmt


def ts_sql(col: str, tz: str, fmt: str | None = None) -> tuple[str, str, str]:
    """SQL for (ts_utc, ts_precision, ts_assumed_tz) from a VARCHAR column expression.

    Accepted: 10-digit UNIX seconds, 13-digit milliseconds, seconds with a fraction, 14-digit yyyymmddHHMMSS, ISO
    8601 or similar text with Z, a numeric offset or a UTC/GMT suffix, and text without a zone (read in ``tz`` and
    flagged). ``fmt`` adds a strptime format for exports such as Excel-localised dates (also read in ``tz``).
    Anything else is left unparsed (NULL), never guessed.
    """
    s = f"trim({col})"
    sec = f"regexp_full_match({s}, '[0-9]{{10}}')"
    ms = f"regexp_full_match({s}, '[0-9]{{13}}')"
    frac = f"regexp_full_match({s}, '[0-9]{{10}}\\.[0-9]{{1,9}}')"
    compact = f"regexp_full_match({s}, '[0-9]{{14}}')"
    off = (f"regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}(:[0-9]{{2}}([.,][0-9]+)?)?"
           f"\\s*([Zz]|[+-][0-9]{{2}}(:?[0-9]{{2}})?|\\s(UTC|GMT|UT|utc|gmt))$')")
    zone_word = f"regexp_matches({s}, '\\s[A-Za-z][A-Za-z_/+-]*$')"
    if fmt:
        naive = f"coalesce(try_strptime({s}, {_lit(fmt)}), try_cast({s} AS TIMESTAMP))"
    else:
        naive = f"try_cast({s} AS TIMESTAMP)"
    compact_ts = f"try_strptime({s}, '%Y%m%d%H%M%S')"

    def to_utc(e):
        return e if tz == "UTC" else f"timezone('UTC', timezone({_lit(tz)}, {e}))"

    ts = (f"CASE WHEN {s} IS NULL OR {s} = '' THEN NULL "
          f"WHEN {sec} THEN make_timestamp(CAST({s} AS BIGINT) * 1000000) "
          f"WHEN {ms} THEN make_timestamp(CAST({s} AS BIGINT) * 1000) "
          f"WHEN {frac} THEN make_timestamp(CAST(round(CAST({s} AS DECIMAL(22,9)) * 1000000) AS BIGINT)) "
          f"WHEN {compact} THEN {to_utc(compact_ts)} "
          f"WHEN {off} THEN CAST(try_cast({s} AS TIMESTAMPTZ) AS TIMESTAMP) "
          f"WHEN {zone_word} THEN NULL "
          f"WHEN regexp_matches({s}, '^[0-9]+$') THEN NULL "
          f"ELSE {to_utc(naive)} END")
    prec = (f"CASE WHEN ({ts}) IS NULL THEN NULL WHEN {sec} THEN 's' WHEN {ms} THEN 'ms' "
            f"WHEN {frac} THEN 'subsecond' WHEN {compact} THEN 's' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}[.,][0-9]') THEN 'subsecond' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}') THEN 's' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}') THEN 'minute' ELSE 'day' END")
    assumed = f"(({ts}) IS NOT NULL AND NOT ({sec} OR {ms} OR {frac} OR {off}))"
    return ts, prec, assumed


URL_DOMAIN_SQL = (
    "lower(url_decode(nullif(regexp_extract(replace(regexp_replace(trim({u}), '[\\t\\r\\n]', '', 'g'), '\\', '/'), "
    "'^[A-Za-z][A-Za-z0-9+.-]*:/*(?:[^/?#]*@)?(\\[[^\\]/?#]*\\]|[^/?#:]+)', 1), '')))")


def _field_expr(field: str, idx: int | None) -> str:
    if idx is None:
        return "NULL"
    c = f"t.c{idx}"
    if field in ("event", "email"):
        return f"lower(trim({c}))"
    if field in ("originating_ip", "outbound_ip", "api_key_id", "credential_id", "message_id", "recv_message_id",
                 "subuser"):
        return f"trim({c})"
    return c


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


def _extract_zip(case: Case, zpath: Path, zsha: str, max_bytes: int) -> tuple[Path, list[dict]]:
    """Extract every member into a temporary directory, then move it into place. Returns (dir, members)."""
    final = case.guard_output(case.extracted_dir / zsha[:16])
    tmp = case.guard_output(case.extracted_dir / f".tmp-{zsha[:16]}-{os.getpid()}")
    referenced = any((e.get("extracted_path") or "").startswith(str(final) + os.sep) for e in case.evidence)
    if referenced:
        raise IntakeError(f"{zpath}: its extraction directory is already used by evidence in this case")
    _remove_tree(case, final)
    _remove_tree(case, tmp)
    tmp.mkdir(parents=True)
    members = []
    try:
        with zipfile.ZipFile(zpath) as z:
            infos = [i for i in z.infolist() if not i.is_dir()]
            total = sum(i.file_size for i in infos)
            if total > max_bytes:
                raise IntakeError(f"{zpath}: {total:,} bytes uncompressed exceeds the limit of {max_bytes:,} "
                                  f"(raise it with --max-uncompressed-gb)")
            for idx, i in enumerate(infos):
                name = i.filename
                base = os.path.basename(name)
                if name.startswith("__MACOSX/") or base.startswith("._"):
                    members.append({"member": name, "skipped": "macOS resource-fork stub"})
                    continue
                if i.compress_size and i.file_size / i.compress_size > ZIP_MAX_RATIO:
                    raise IntakeError(f"{zpath}: member {name!r} has a compression ratio above {ZIP_MAX_RATIO}")
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", base) or "member"
                target = case.guard_output(tmp / f"{idx:03d}_{safe}")
                written = 0
                with z.open(i) as src, open(target, "wb") as dst:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        written += len(chunk)
                        dst.write(chunk)
                    left = getattr(src, "_compress_left", 0)
                    dec = getattr(src, "_decompressor", None)
                    if left or (dec is not None and hasattr(dec, "eof") and not dec.eof):
                        raise IntakeError(f"{zpath}: member {name!r} holds more data than its header declares")
                if written != i.file_size:
                    raise IntakeError(f"{zpath}: member {name!r} is {written:,} bytes, header says {i.file_size:,}")
                members.append({"member": name, "file": target.name})
        os.replace(tmp, final)
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError) as e:
        _remove_tree(case, tmp)
        raise IntakeError(f"{zpath}: the zip file is damaged or truncated ({e})") from None
    except BaseException:
        _remove_tree(case, tmp)
        raise
    for m in members:
        if "file" in m:
            m["path"] = final / m.pop("file")
    return final, members


def _sniff_member(path: Path) -> str:
    """'gzip', 'csv' or 'json' by content; '' when the member does not look like either."""
    comp = _compression(path)
    if comp == "gzip":
        return "gzip"
    with open(path, "rb") as f:
        head = f.read(4096)
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped[:1] in (b"[", b"{"):
        return "json"
    if b"," in head.split(b"\n", 1)[0] and b"\x00" not in head:
        return "csv"
    return ""


# ----- intake -------------------------------------------------------------------------------------------------

def _readable_path(path: Path):
    """DuckDB treats [ ] * ? { } in a path as a glob. Read such files through a link in a glob-free directory."""
    if not (_GLOB_CHARS & set(str(path))):
        return str(path), None
    d = tempfile.mkdtemp(prefix="valkyrie_")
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


def intake(case: Case, con, files: list[Path], opts: dict) -> list[dict]:
    """Hash, parse and record each file. Returns the manifest entries added (saved as each file completes)."""
    if opts["source"] not in SOURCES:
        raise IntakeError(f"unknown --source {opts['source']!r}; supported: {', '.join(SOURCES)}")
    added = []
    for f in files:
        p = Path(os.path.abspath(f))
        if not p.is_file():
            raise IntakeError(f"{p} is not a regular file")
        protect = case.check_evidence_location(p)
        comp = _compression(p)
        stats = _scan(_file_chunks(p))
        sha = stats["sha256"]
        expected = opts.get("expected_sha256")
        if expected and expected.lower() != sha:
            raise IntakeError(f"{p}: SHA-256 {sha} does not match the collection-time hash {expected}")
        prior = case.find_by_sha256(sha)
        if prior:
            raise IntakeError(f"{p} is already in the case as evidence {prior['evidence_id']} ({prior['path']}); "
                              f"to correct its window or filter use 'valkyrie-ir evidence annotate'")
        base = {
            "path": str(p),
            "realpath": os.path.realpath(p),
            "sha256": sha,
            "size_bytes": stats["size"],
            "custody": ("SHA-256 matched the collection-time hash supplied at intake" if expected
                        else "pre-intake custody unverified: no collection-time hash was supplied"),
            "writable_at_intake": _writable(p),
            "intake_utc": utc_now(),
            "source_type": opts["source"],
            "requested_start": opts.get("requested_start"),
            "requested_end": opts.get("requested_end"),
            "filter": opts.get("filter"),
            "received_from": opts.get("received_from"),
            "collected_utc": opts.get("collected_utc"),
            "note": opts.get("note"),
        }
        if comp == "zip":
            entries = _intake_zip(case, con, p, sha, base, opts)
        else:
            if comp == "gzip":
                stats = dict(stats, **{k: v for k, v in _scan(_gzip_chunks(p)).items()
                                       if k not in ("sha256", "size")})
            entry = dict(base, evidence_id=case.next_evidence_id(), role="parsed")
            entries = [_parse_one(con, p, comp, stats, entry, opts)]
        if protect is not None:
            case.protect_dir(protect)
        case.evidence.extend(entries)
        case.save()
        added.extend(entries)
    return added


def _intake_zip(case: Case, con, zpath: Path, zsha: str, base: dict, opts: dict) -> list[dict]:
    """All members or nothing: on any failure, the store rows and the extracted files are removed again."""
    final, members = _extract_zip(case, zpath, zsha, opts["max_uncompressed_bytes"])
    next_id = case.next_evidence_id()
    container = dict(base, evidence_id=next_id, role="container", members=[m["member"] for m in members])
    entries = [container]
    seen: dict[str, int] = {}
    try:
        for m in members:
            next_id += 1
            entry = dict(base, path=str(zpath) + "!" + m["member"], realpath=None, evidence_id=next_id,
                         container_evidence_id=container["evidence_id"], container_sha256=zsha)
            if "skipped" in m:
                entry.update(role="member-skipped", sha256="", size_bytes=0, reason=m["skipped"],
                             custody=f"in container evidence {container['evidence_id']}")
                entries.append(entry)
                continue
            mpath = m["path"]
            mstats = _scan(_file_chunks(mpath))
            entry.update(extracted_path=str(mpath), sha256=mstats["sha256"], size_bytes=mstats["size"],
                         custody=f"extracted from container evidence {container['evidence_id']} ({zsha})")
            dup = case.find_by_sha256(mstats["sha256"])
            dup_id = dup["evidence_id"] if dup else seen.get(mstats["sha256"])
            if dup_id is not None:
                entry.update(role="member-duplicate", duplicate_of=dup_id,
                             reason=f"identical to evidence {dup_id}; not parsed again")
                entries.append(entry)
                continue
            kind = _sniff_member(mpath)
            wanted = "json" if opts["source"] == "sendgrid-stats-json" else "csv"
            if kind == "gzip":
                mstats = dict(mstats, **{k: v for k, v in _scan(_gzip_chunks(mpath)).items()
                                         if k not in ("sha256", "size")})
            elif kind != wanted:
                entry.update(role="member-not-parsed",
                             reason=f"content does not look like {wanted.upper()} for --source {opts['source']}")
                entries.append(entry)
                continue
            entry["role"] = "parsed"
            entries.append(_parse_one(con, mpath, "gzip" if kind == "gzip" else "none", mstats, entry,
                                      dict(opts, map_lenient=True)))
            seen[mstats["sha256"]] = next_id
        used = {c for e in entries for c, note in (e.get("column_notes") or {}).items() if "by --map" in note}
        unused = [c for c in (opts.get("overrides") or {}) if c not in used]
        if unused and opts["source"] == "sendgrid-activity-csv":
            raise IntakeError(f"{zpath}: --map names columns that no member has: {unused}")
    except BaseException:
        ids = [e["evidence_id"] for e in entries]
        for table in ("sg_event", "sg_reject", "sg_stats"):
            con.execute(f"DELETE FROM {table} WHERE evidence_id IN ({','.join(map(str, ids))})")
        _remove_tree(case, final)
        raise
    for e in entries:
        if e.get("extracted_path"):
            os.chmod(e["extracted_path"], stat.S_IRUSR | stat.S_IRGRP)
    return entries


def _parse_one(con, path: Path, comp: str, stats: dict, entry: dict, opts: dict) -> dict:
    entry = dict(entry)
    eid = entry["evidence_id"]
    entry["line_stats"] = {k: stats[k] for k in ("lines", "line_breaks", "line_mode", "blank_lines", "final_newline")}
    for table in ("sg_event", "sg_reject", "sg_stats"):   # leftovers from an interrupted intake with the same id
        con.execute(f"DELETE FROM {table} WHERE evidence_id = ?", [eid])
    if opts["source"] == "sendgrid-stats-json":
        entry.update(_ingest_stats(con, path, comp, eid, opts))
    else:
        entry.update(_ingest_activity_csv(con, path, comp, eid, entry["sha256"], stats, opts))
    return entry


def _json_keys(header: list[str]) -> list[str]:
    """Header names for the raw JSON, with repeated names suffixed _2, _3, ... so no value is lost."""
    seen: dict[str, int] = {}
    out = []
    for h in header:
        seen[h] = seen.get(h, 0) + 1
        out.append(h if seen[h] == 1 else f"{h}_{seen[h]}")
    return out


def _ingest_activity_csv(con, path: Path, comp: str, eid: int, sha: str, stats: dict, opts: dict) -> dict:
    delim = opts.get("delimiter") or ","
    if len(delim) != 1:
        raise IntakeError("--delimiter must be a single character")
    encoding = opts.get("encoding") or "utf-8"
    if encoding not in ENCODINGS:
        raise IntakeError(f"--encoding must be one of {', '.join(ENCODINGS)}")
    header, header_breaks = read_header(path, comp, delim, encoding)
    problems = header_problems(header)
    if problems:
        raise IntakeError(f"{path}: the first line does not look like a header ({'; '.join(problems)}). If the "
                          f"file was split or trimmed, put the original header line back on a copy and intake that.")
    overrides = opts.get("overrides") or {}
    if opts.get("map_lenient"):   # zip members: a --map applies to the members that have the column
        overrides = {c: f for c, f in overrides.items() if c in header}
    try:
        mapping, notes, duplicates = map_columns(header, overrides)
    except ValueError as e:
        raise IntakeError(str(e)) from None
    if "ts" not in mapping:
        raise IntakeError(f"{path}: no timestamp column found among {header}; name it with --map COLUMN=ts")
    tz = check_tz(con, opts.get("assume_tz") or "UTC")
    fmt = check_ts_format(con, opts.get("ts_format"))
    n = len(header)
    cols = ", ".join(f"'c{i}': 'VARCHAR'" for i in range(n))
    stg, rej, rejscan = f"_stg_{eid}", f"_rej_{eid}", f"_rejscan_{eid}"
    for t in (stg, rej, rejscan):
        con.execute(f"DROP TABLE IF EXISTS {t}")
    readable, tmpdir = _readable_path(path)
    enc_opt = "" if encoding == "utf-8" else f", encoding = {_lit(encoding)}"
    try:
        con.execute(
            f"CREATE TABLE {stg} AS SELECT * FROM read_csv(?, auto_detect = false, header = true, "
            f"columns = {{{cols}}}, delim = ?, quote = '\"', escape = '\"', nullstr = ?, store_rejects = true, "
            f"rejects_table = '{rej}', rejects_scan = '{rejscan}', max_line_size = {MAX_LINE_SIZE}, "
            f"compression = ?{enc_opt})",
            [readable, delim, NULLSTR, "gzip" if comp == "gzip" else "none"])
    except Exception as e:
        for t in (stg, rej, rejscan):
            con.execute(f"DROP TABLE IF EXISTS {t}")
        raise IntakeError(f"{path}: DuckDB could not read the CSV: {str(e).splitlines()[0]}") from None
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)
    try:
        parsed = con.execute(f"SELECT count(*) FROM {stg}").fetchone()[0]
        reject_lines = [r[0] for r in con.execute(f"SELECT DISTINCT line FROM {rej} ORDER BY 1").fetchall()]
        ch = "chr(13)" if stats["line_mode"] == "cr" else "chr(10)"
        embedded = con.execute("SELECT coalesce(sum(" + " + ".join(
            f"coalesce(length(c{i}) - length(replace(c{i}, {ch}, '')), 0)" for i in range(n)) +
            f"), 0) FROM {stg}").fetchone()[0] if parsed else 0
        accounted = 1 + header_breaks + parsed + int(embedded) + len(reject_lines) + stats["blank_lines"]
        unaccounted = stats["lines"] - accounted
        if unaccounted > 0 and not opts.get("accept_unaccounted_lines"):
            first = f" The first rejected record is at CSV line {reject_lines[0]}." if reject_lines else ""
            raise IntakeError(
                f"{path}: {unaccounted:,} line(s) of the file are not accounted for by the {parsed:,} parsed and "
                f"{len(reject_lines):,} rejected record(s). Records were probably swallowed by an unclosed "
                f"quote.{first} Counts, the export-cap check and the time edges would be wrong, so nothing was "
                f"stored. Inspect the file; to store what parses anyway, re-run with --accept-unaccounted-lines.")
        ts, prec, assumed = ts_sql(f"t.c{mapping['ts'][1]}", tz, fmt)
        fields = [f for f in ALIASES if f != "ts"]
        exprs = {f: _field_expr(f, mapping[f][1] if f in mapping else None) for f in fields}
        keys = _json_keys(header)
        raw = "json_object(" + ", ".join(f"{_lit(k)}, t.c{i}" for i, k in enumerate(keys)) + ")"
        select = f"""
            SELECT {eid}, s.ord,
                   sha256({_lit(sha + ':')} || CAST(s.ord AS VARCHAR)),
                   sha256(CAST(s.raw AS VARCHAR)),
                   s.ts_raw, s.ts_utc, s.ts_precision, s.ts_assumed_tz,
                   s.event, s.message_id,
                   CASE WHEN s.message_id IS NULL OR s.message_id = '' THEN NULL
                        ELSE split_part(s.message_id, '.', 1) END,
                   s.recv_message_id, s.api_key_id, s.credential_id, s.email,
                   nullif(regexp_extract(s.email, '@([^@\\s<>|`"]+)$', 1), ''),
                   s.from_addr, s.subject, s.originating_ip, s.outbound_ip, s.outbound_ip_type, s.reason, s.url,
                   {URL_DOMAIN_SQL.format(u='s.url')},
                   s.mx, s.attempt, s.asm_group_id, s.template_id, s.category, s.subuser, s.user_agent, s.raw
            FROM (SELECT t.rowid + 1 AS ord, {raw} AS raw, t.c{mapping['ts'][1]} AS ts_raw,
                         {ts} AS ts_utc, {prec} AS ts_precision, {assumed} AS ts_assumed_tz,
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
                  FROM {stg} t) s"""
        con.execute("BEGIN TRANSACTION")
        try:
            con.execute(f"INSERT INTO sg_event {select}")
            con.execute(f"INSERT INTO sg_reject SELECT {eid}, line, column_idx, column_name, error_type, "
                        f"error_message, csv_line FROM {rej}")
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
    finally:
        for t in (stg, rej, rejscan):
            con.execute(f"DROP TABLE IF EXISTS {t}")
    unparsed, lo, hi = con.execute(
        "SELECT count(*) FILTER (WHERE ts_utc IS NULL), min(ts_utc), max(ts_utc) FROM sg_event WHERE evidence_id = ?",
        [eid]).fetchone()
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
        "records_rejected": len(reject_lines),
        "lines_unaccounted": max(0, unaccounted),
        "ts_unparsed": unparsed,
        "ts_min_utc": lo.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if lo else None,
        "ts_max_utc": hi.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if hi else None,
    }


def _ingest_stats(con, path: Path, comp: str, eid: int, opts: dict) -> dict:
    """GET /v3/stats or /v3/subusers/stats response bodies: [{date, stats: [{type?, name?, metrics: {...}}]}]."""
    try:
        opener = gzip.open if comp == "gzip" else open
        with opener(path, "rb") as f:
            raw = f.read(MAX_JSON_BYTES + 1)
    except (OSError, EOFError, zlib.error) as e:
        raise IntakeError(f"{path}: cannot read ({e})") from None
    if len(raw) > MAX_JSON_BYTES:
        raise IntakeError(f"{path}: larger than {MAX_JSON_BYTES:,} bytes")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise IntakeError(f"{path}: not valid UTF-8 JSON ({e})") from None
    if isinstance(data, dict) and "errors" in data:
        raise IntakeError(f"{path}: the API returned an error body, not statistics: {str(data)[:300]}")
    if isinstance(data, dict) and isinstance(data.get("stats"), list) and "date" in data:
        data = [data]
    if not isinstance(data, list):
        raise IntakeError(f"{path}: expected a JSON list of {{date, stats}} objects")
    rows, keys, repeated, dates = [], set(), 0, []
    for i, day in enumerate(data):
        if not isinstance(day, dict) or "date" not in day or not isinstance(day.get("stats"), list):
            raise IntakeError(f"{path}: element {i} is not a {{date, stats}} object")
        try:
            d = datetime.strptime(str(day["date"])[:10], "%Y-%m-%d").date()
        except ValueError:
            raise IntakeError(f"{path}: element {i} has an unreadable date {day['date']!r}") from None
        dates.append(d)
        for s in day["stats"]:
            metrics = s.get("metrics") if isinstance(s, dict) else None
            if not isinstance(metrics, dict):
                raise IntakeError(f"{path}: element {i} has a stats entry without metrics")
            scope_type = str(s.get("type") or "global")
            scope_name = str(s.get("name") or "")
            for k, v in metrics.items():
                if isinstance(v, bool) or not isinstance(v, (int, float)) or \
                        (isinstance(v, float) and (not math.isfinite(v) or v != int(v))):
                    raise IntakeError(f"{path}: metric {k!r} on {d} is not a whole number: {v!r}")
                key = (d, scope_type, scope_name, str(k))
                if key in keys:
                    repeated += 1
                keys.add(key)
                rows.append((eid, d, scope_type, scope_name, str(k), int(v)))
    if rows:
        con.executemany("INSERT INTO sg_stats VALUES (?, ?, ?, ?, ?, ?)", rows)
    uniq = sorted(set(dates))
    steps = sorted({(b - a).days for a, b in zip(uniq, uniq[1:])})
    return {"stats_rows": len(rows), "days": len(uniq), "stats_repeated_values": repeated,
            "aggregated_by": opts.get("aggregated_by") or "day", "date_steps_days": steps}
