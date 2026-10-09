"""Intake of SendGrid exports into the case store, with per-record provenance.

Nothing here writes to an evidence file. Every file is hashed before it is parsed; every parsed record keeps its
ordinal, a record id and a hash of its verbatim field values; records DuckDB cannot parse are stored in ``sg_reject``
with their record number and counted, never dropped silently.
"""

import csv
import gzip
import hashlib
import json
import os
import re
import stat
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from valkyrie_ir.audit import utc_now
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.sendgrid.schema import ALIASES, map_columns

NULLSTR = "\x01VALKYRIE_NULL\x01"   # never matches a real field, so empty fields stay '' (present but empty)
MAX_LINE_SIZE = 16 * 1024 * 1024
MAX_JSON_BYTES = 512 * 1024 * 1024
ZIP_MAX_RATIO = 1000
_TZ_NAME = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")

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


def _hash_and_count(path: Path) -> tuple[str, int, int]:
    """SHA-256, size and newline count of the raw file bytes."""
    h = hashlib.sha256()
    size = lines = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
            lines += chunk.count(b"\n")
    return h.hexdigest(), size, lines


def _gzip_lines(path: Path) -> int:
    n = 0
    with gzip.open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            n += chunk.count(b"\n")
    return n


def _compression(path: Path) -> str:
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic[:2] == b"\x1f\x8b":
        return "gzip"
    if magic == b"PK\x03\x04":
        return "zip"
    return "none"


def read_header(path: Path, compression: str, delimiter: str) -> list[str]:
    opener = gzip.open if compression == "gzip" else open
    with opener(path, "rb") as f:
        head = f.read(4)
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise IntakeError(f"{path}: UTF-16 encoded; convert it to UTF-8 first (the original stays the evidence)")
    try:
        with opener(path, "rt", encoding="utf-8-sig", newline="") as f:
            header = next(csv.reader(f, delimiter=delimiter))
    except StopIteration:
        raise IntakeError(f"{path}: the file is empty") from None
    except UnicodeDecodeError as e:
        raise IntakeError(f"{path}: the header is not valid UTF-8 ({e})") from None
    except csv.Error as e:
        raise IntakeError(f"{path}: cannot read the CSV header ({e})") from None
    if not header or all(not h.strip() for h in header):
        raise IntakeError(f"{path}: no header row")
    return header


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


def ts_sql(col: str, tz: str) -> tuple[str, str, str]:
    """SQL for (ts_utc, ts_precision, ts_assumed_tz) from a VARCHAR column expression."""
    s = f"trim({col})"
    sec = f"regexp_full_match({s}, '[0-9]{{9,11}}')"
    ms = f"regexp_full_match({s}, '[0-9]{{12,14}}')"
    frac = f"regexp_full_match({s}, '[0-9]{{9,11}}\\.[0-9]{{1,9}}')"
    off = (f"regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}(:[0-9]{{2}}([.,][0-9]+)?)?"
           f"\\s*(Z|z|[+-][0-9]{{2}}(:?[0-9]{{2}})?)$')")
    naive = f"try_cast({s} AS TIMESTAMP)"
    naive_utc = naive if tz == "UTC" else f"timezone('UTC', timezone({_lit(tz)}, {naive}))"
    ts = (f"CASE WHEN {s} IS NULL OR {s} = '' THEN NULL "
          f"WHEN {sec} THEN make_timestamp(CAST({s} AS BIGINT) * 1000000) "
          f"WHEN {ms} THEN make_timestamp(CAST({s} AS BIGINT) * 1000) "
          f"WHEN {frac} THEN make_timestamp(CAST(round(CAST({s} AS DECIMAL(22,9)) * 1000000) AS BIGINT)) "
          f"WHEN {off} THEN CAST(try_cast({s} AS TIMESTAMPTZ) AS TIMESTAMP) "
          f"ELSE {naive_utc} END")
    prec = (f"CASE WHEN ({ts}) IS NULL THEN NULL WHEN {sec} THEN 's' WHEN {ms} THEN 'ms' "
            f"WHEN {frac} THEN 'subsecond' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}[.,][0-9]') THEN 'subsecond' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}') THEN 's' "
            f"WHEN regexp_matches({s}, '[0-9]{{2}}:[0-9]{{2}}') THEN 'minute' ELSE 'day' END")
    assumed = f"(({ts}) IS NOT NULL AND NOT ({sec} OR {ms} OR {frac} OR {off}))"
    return ts, prec, assumed


def _field_expr(field: str, col: str | None) -> str:
    if col is None:
        return "NULL"
    c = f"t.{_q(col)}"
    if field in ("event",):
        return f"lower(trim({c}))"
    if field == "email":
        return f"lower(trim({c}))"
    if field in ("originating_ip", "outbound_ip", "api_key_id", "credential_id", "message_id", "recv_message_id"):
        return f"trim({c})"
    return c


def _extract_zip(case: Case, zpath: Path, zsha: str, max_bytes: int) -> list[tuple[str, Path]]:
    out_dir = case.guard_output(case.analysis_dir / "extracted" / zsha[:16])
    out: list[tuple[str, Path]] = []
    with zipfile.ZipFile(zpath) as z:
        members = [i for i in z.infolist() if not i.is_dir()]
        total = sum(i.file_size for i in members)
        if total > max_bytes:
            raise IntakeError(f"{zpath}: {total:,} bytes uncompressed exceeds the limit of {max_bytes:,} "
                              f"(raise it with --max-uncompressed-gb)")
        for i in members:
            if i.compress_size and i.file_size / i.compress_size > ZIP_MAX_RATIO:
                raise IntakeError(f"{zpath}: member {i.filename!r} has a compression ratio above {ZIP_MAX_RATIO}")
        out_dir.mkdir(parents=True, exist_ok=True)
        for idx, i in enumerate(members):
            base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(i.filename)) or "member"
            target = case.guard_output(out_dir / f"{idx:03d}_{base}")
            written = 0
            with z.open(i) as src, open(target, "wb") as dst:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    written += len(chunk)
                    if written > i.file_size:
                        raise IntakeError(f"{zpath}: member {i.filename!r} is larger than its header says")
                    dst.write(chunk)
            os.chmod(target, stat.S_IRUSR | stat.S_IRGRP)
            out.append((i.filename, target))
    return out


def _writable(path: Path) -> bool:
    """True when any write permission bit is set (os.access is always true for root, so it is not used)."""
    return bool(os.stat(path).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def intake(case: Case, con, files: list[Path], opts: dict) -> list[dict]:
    """Hash, parse and record each file. Returns the manifest entries added."""
    if opts["source"] not in SOURCES:
        raise IntakeError(f"unknown --source {opts['source']!r}; supported: {', '.join(SOURCES)}")
    added = []
    for f in files:
        p = Path(os.path.abspath(f))
        if not p.is_file():
            raise IntakeError(f"{p} is not a regular file")
        case.check_evidence_location(p)
        sha, size, lines = _hash_and_count(p)
        expected = opts.get("expected_sha256")
        if expected and expected.lower() != sha:
            raise IntakeError(f"{p}: SHA-256 {sha} does not match the collection-time hash {expected}")
        prior = case.find_by_sha256(sha)
        if prior:
            raise IntakeError(f"{p} is already in the case as evidence {prior['evidence_id']} ({prior['path']})")
        base = {
            "path": str(p),
            "realpath": os.path.realpath(p),
            "sha256": sha,
            "size_bytes": size,
            "custody": ("SHA-256 matched the collection-time hash supplied at intake" if expected
                        else "pre-intake custody unverified: no collection-time hash was supplied"),
            "writable_at_intake": _writable(p),
            "intake_utc": utc_now(),
            "source_type": opts["source"],
            "requested_start": opts.get("requested_start"),
            "requested_end": opts.get("requested_end"),
            "filter": opts.get("filter"),
            "received_from": opts.get("received_from"),
            "note": opts.get("note"),
        }
        comp = _compression(p)
        if comp == "zip":
            members = _extract_zip(case, p, sha, opts["max_uncompressed_bytes"])
            container = dict(base)
            container.update({"evidence_id": case.next_evidence_id(), "role": "container",
                              "members": [m for m, _ in members]})
            case.evidence.append(container)
            case.save()
            added.append(container)
            for member, mpath in members:
                msha, msize, mlines = _hash_and_count(mpath)
                entry = dict(base)
                entry.update({"path": str(p) + "!" + member, "realpath": None, "extracted_path": str(mpath),
                              "sha256": msha, "size_bytes": msize, "container_sha256": sha,
                              "custody": f"extracted from container evidence {container['evidence_id']} ({sha})"})
                if not member.lower().endswith((".csv", ".json")):
                    entry.update({"evidence_id": case.next_evidence_id(), "role": "member-not-parsed"})
                    case.evidence.append(entry)
                    case.save()
                    added.append(entry)
                    continue
                added.append(_parse_one(case, con, mpath, "none", mlines, entry, opts))
        else:
            if comp == "gzip":
                lines = _gzip_lines(p)
            added.append(_parse_one(case, con, p, comp, lines, base, opts))
    return added


def _parse_one(case: Case, con, path: Path, comp: str, physical_lines: int, entry: dict, opts: dict) -> dict:
    eid = case.next_evidence_id()
    entry = dict(entry)
    entry.update({"evidence_id": eid, "role": "parsed", "physical_lines": physical_lines})
    # leftovers from an interrupted earlier intake with the same id
    for table in ("sg_event", "sg_reject", "sg_stats"):
        con.execute(f"DELETE FROM {table} WHERE evidence_id = ?", [eid])
    if opts["source"] == "sendgrid-stats-json":
        entry.update(_ingest_stats(con, path, comp, eid))
    else:
        entry.update(_ingest_activity_csv(con, path, comp, eid, entry["sha256"], opts))
    case.evidence.append(entry)
    case.save()
    return entry


def _ingest_activity_csv(con, path: Path, comp: str, eid: int, sha: str, opts: dict) -> dict:
    delim = opts.get("delimiter") or ","
    if len(delim) != 1:
        raise IntakeError("--delimiter must be a single character")
    header = read_header(path, comp, delim)
    try:
        mapping, notes = map_columns(header, opts.get("overrides") or {})
    except ValueError as e:
        raise IntakeError(str(e)) from None
    if "ts" not in mapping:
        raise IntakeError(f"{path}: no timestamp column found among {header}; name it with --map COLUMN=ts")
    tz = check_tz(con, opts.get("assume_tz") or "UTC")
    stg, rej, rejscan = f"_stg_{eid}", f"_rej_{eid}", f"_rejscan_{eid}"
    con.execute(f"DROP TABLE IF EXISTS {stg}")
    try:
        con.execute(
            f"CREATE TABLE {stg} AS SELECT * FROM read_csv(?, header = true, all_varchar = true, "
            f"delim = ?, quote = '\"', escape = '\"', nullstr = ?, store_rejects = true, "
            f"rejects_table = '{rej}', rejects_scan = '{rejscan}', max_line_size = {MAX_LINE_SIZE}, "
            f"compression = ?)",
            [str(path), delim, NULLSTR, "gzip" if comp == "gzip" else "none"])
    except Exception as e:
        raise IntakeError(f"{path}: DuckDB could not read the CSV: {e}") from None
    duck_cols = [r[0] for r in con.execute(f"DESCRIBE {stg}").fetchall()]
    if len(duck_cols) != len(header):
        con.execute(f"DROP TABLE IF EXISTS {stg}")
        raise IntakeError(f"{path}: DuckDB found {len(duck_cols)} columns but the header has {len(header)}; "
                          f"check --delimiter")
    by_name = dict(zip(header, duck_cols))
    duck_map = {field: by_name[col] for field, col in mapping.items()}
    ts, prec, assumed = ts_sql(f"t.{_q(duck_map['ts'])}", tz)
    fields = [f for f in ALIASES if f != "ts"]
    exprs = {f: _field_expr(f, duck_map.get(f)) for f in fields}
    msg = exprs["message_id"]
    email = exprs["email"]
    url = exprs["url"]
    select = f"""
        SELECT {eid}, t.rowid + 1,
               sha256({_lit(sha + ':')} || CAST(t.rowid + 1 AS VARCHAR)),
               sha256(CAST(to_json(t) AS VARCHAR)),
               t.{_q(duck_map['ts'])}, {ts}, {prec}, {assumed},
               {exprs['event']}, {msg},
               CASE WHEN {msg} IS NULL OR {msg} = '' THEN NULL ELSE split_part({msg}, '.', 1) END,
               {exprs['recv_message_id']}, {exprs['api_key_id']}, {exprs['credential_id']},
               {email}, nullif(regexp_extract({email}, '@([^@]+)$', 1), ''),
               {exprs['from_addr']}, {exprs['subject']}, {exprs['originating_ip']}, {exprs['outbound_ip']},
               {exprs['outbound_ip_type']}, {exprs['reason']}, {url},
               lower(nullif(regexp_extract({url}, '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?([^/?#:]+)', 1), '')),
               {exprs['mx']}, {exprs['attempt']}, {exprs['asm_group_id']}, {exprs['template_id']},
               {exprs['category']}, {exprs['subuser']}, {exprs['user_agent']},
               to_json(t)
        FROM {stg} t"""
    con.execute("BEGIN TRANSACTION")
    try:
        con.execute(f"INSERT INTO sg_event {select}")
        con.execute(f"INSERT INTO sg_reject SELECT {eid}, line, column_idx, column_name, error_type, "
                    f"error_message, csv_line FROM {rej}")
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
    finally:
        for t in (stg, rej, rejscan):
            con.execute(f"DROP TABLE IF EXISTS {t}")
    parsed, unparsed, lo, hi = con.execute(
        "SELECT count(*), count(*) FILTER (WHERE ts_utc IS NULL), min(ts_utc), max(ts_utc) "
        "FROM sg_event WHERE evidence_id = ?", [eid]).fetchone()
    rejected = con.execute("SELECT count(DISTINCT line) FROM sg_reject WHERE evidence_id = ?", [eid]).fetchone()[0]
    return {
        "delimiter": delim,
        "assume_tz": tz,
        "header": header,
        "column_map": mapping,
        "column_notes": notes,
        "fields_not_in_export": sorted(f for f in ALIASES if f not in mapping),
        "records_parsed": parsed,
        "records_rejected": rejected,
        "ts_unparsed": unparsed,
        "ts_min_utc": lo.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if lo else None,
        "ts_max_utc": hi.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if hi else None,
    }


def _ingest_stats(con, path: Path, comp: str, eid: int) -> dict:
    """GET /v3/stats or /v3/subusers/stats response bodies: [{date, stats: [{type?, name?, metrics: {...}}]}]."""
    opener = gzip.open if comp == "gzip" else open
    with opener(path, "rb") as f:
        raw = f.read(MAX_JSON_BYTES + 1)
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
    rows = []
    for i, day in enumerate(data):
        if not isinstance(day, dict) or "date" not in day or not isinstance(day.get("stats"), list):
            raise IntakeError(f"{path}: element {i} is not a {{date, stats}} object")
        try:
            d = datetime.strptime(str(day["date"])[:10], "%Y-%m-%d").date()
        except ValueError:
            raise IntakeError(f"{path}: element {i} has an unreadable date {day['date']!r}") from None
        for s in day["stats"]:
            metrics = s.get("metrics") if isinstance(s, dict) else None
            if not isinstance(metrics, dict):
                raise IntakeError(f"{path}: element {i} has a stats entry without metrics")
            scope_type = str(s.get("type") or "global")
            scope_name = str(s.get("name") or "")
            for k, v in metrics.items():
                if isinstance(v, bool) or not isinstance(v, (int, float)) or v != int(v):
                    raise IntakeError(f"{path}: metric {k!r} on {d} is not a whole number: {v!r}")
                rows.append((eid, d, scope_type, scope_name, str(k), int(v)))
    if rows:
        con.executemany("INSERT INTO sg_stats VALUES (?, ?, ?, ?, ?, ?)", rows)
    return {"stats_rows": len(rows), "days": len(data)}
