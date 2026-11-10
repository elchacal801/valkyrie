"""Store checks for Email Logs evidence: row counts against the manifest (``check_store``, before every report) and
the checks of ``verify`` (``verify_store``): every stored field against its derivation, and the response rows, the
rejected records and the order and content of the records against what the evidence file and the files read with it
give now."""

import hashlib
import json
import os
import zlib
from datetime import datetime
from pathlib import Path

from valkyrie_ir.sendgrid.emaillogs import reader as R
from valkyrie_ir.sendgrid.emaillogs.intake import RESPONSE_COLS, _Records, chunks, derive, record_id_sql
from valkyrie_ir.sendgrid.emaillogs.store import event_fields, message_fields, number_candidates_sql, number_texts

TABLE_KEYS = (("sg_logs_response", None), ("sg_logs_message", "messages_parsed"), ("sg_logs_event", "events_parsed"),
              ("sg_logs_reject", "records_rejected"))


def _expected(e: dict, table: str) -> int:
    if table == "sg_logs_response":
        return sum((e.get("responses") or {}).values())
    return int(e.get(dict(TABLE_KEYS)[table]) or 0)


def check_store(con, entries: list[dict]) -> list[str]:
    from valkyrie_ir import store
    out = []
    ids = {e["evidence_id"] for e in entries}
    for table, _ in TABLE_KEYS:
        if not store.has_table(con, table):
            return [f"evidence {', '.join(map(str, sorted(ids)))}: the store has no {table} table"]
    for table, _ in TABLE_KEYS:
        have = dict(con.execute(f"SELECT evidence_id, count(*) FROM {table} GROUP BY 1").fetchall())
        for e in entries:
            n, want = have.get(e["evidence_id"], 0), _expected(e, table)
            if n != want:
                out.append(f"evidence {e['evidence_id']}: store has {n:,} {table} row(s), manifest says {want:,}")
    return out


def _bounds(e: dict) -> tuple[str, str]:
    rng = e.get("ts_plausible_range") or {}
    f = lambda s: datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y-%m-%d %H:%M:%S")   # noqa: E731
    return f(rng["from_utc"]), f(rng["to_utc"])


class _Digest:
    """Stands in for intake's stage file: a running SHA-256 over the staged rows (ordinal, response, pointer, kind or
    message ordinal, SHA-256 of the canonical record), in the order intake stages them."""

    def __init__(self):
        self.h = hashlib.sha256()
        self.rows = 0

    def add(self, row) -> None:
        self.h.update(row_line(row[0], row[1], row[2], row[3], hashlib.sha256(row[4].encode("utf-8")).hexdigest()))
        self.rows += 1


def row_line(ordinal, response_index, pointer, kind, sha) -> bytes:
    return f"{ordinal}\t{response_index}\t{pointer}\t{kind}\t{sha}\n".encode("utf-8")


def _stored_digest(con, sql: str, eid: int) -> tuple[str, int]:
    h, n = hashlib.sha256(), 0
    cur = con.execute(sql, [eid])
    while True:
        rows = cur.fetchmany(50_000)
        if not rows:
            break
        for r in rows:
            h.update(row_line(*r))
        n += len(rows)
    return h.hexdigest(), n


def _same(a, b) -> bool:
    if isinstance(a, str) and isinstance(b, str) and a[:1] in "[{" and b[:1] in "[{":
        try:
            return json.loads(a) == json.loads(b)
        except ValueError:
            return a == b
    return a == b


def _rederive(case, entry: dict) -> tuple:
    """(response rows, rejects, message digest, event digest) from the evidence file and the files read with it, or
    (None, problem)."""
    from valkyrie_ir.sendgrid.ingest import IntakeError, _compression
    from valkyrie_ir.sendgrid.report import clean
    eid = entry["evidence_id"]
    path = case.resolve(entry.get("realpath") or entry.get("path"))
    if path is None or not os.path.isfile(path):
        return None, f"evidence {eid}: the evidence file is missing, so its responses were not checked"
    side = {}
    try:
        for x in entry.get("sidecars") or []:
            sp = case.resolve(x.get("realpath") or x.get("path"))
            if sp is None or not os.path.isfile(sp):
                return None, f"evidence {eid}: its {x['role']} file is missing, so its responses were not checked"
            side[x["role"]] = (Path(sp).read_bytes(), x.get("path") or str(sp))
        blocks = R.header_blocks(*side["headers"]) if "headers" in side else None
        if entry.get("request") is not None:
            lines = R.request_lines(entry["request"].encode("utf-8"), "--request")
        else:
            lines = R.request_lines(*side["request"]) if "request" in side else None
        bodies = R.request_bodies(*side["request body"]) if "request body" in side else None
        rec = _Records(_Digest(), _Digest(), eid)
        label = entry.get("path") or str(path)
        rows = derive(chunks(Path(path), _compression(Path(path)), label), label, eid, blocks, lines, bodies, rec)
    except (R.ReadError, IntakeError) as e:
        why = clean(str(e).replace("; nothing was stored", ""), 1000)
        return None, f"evidence {eid}: the evidence file or a file read with it no longer reads as at intake ({why})"
    except (ValueError, OverflowError, RecursionError, OSError, EOFError, zlib.error) as e:
        # Anything else that reading them raises is reported too, so that verify goes on with its other checks. The
        # text of the error can quote the evidence, so control characters are replaced.
        return None, (f"evidence {eid}: the evidence file or a file read with it no longer reads as at intake "
                      f"({type(e).__name__}: {clean(e, 1000)})")
    return rows, rec.rejects, rec.m, rec.e


def _compare_responses(con, case, entry: dict) -> list[str]:
    eid = entry["evidence_id"]
    got = _rederive(case, entry)
    if got[0] is None:
        return [got[1]]
    rows, rejects, dm, de = got
    out = []
    cur = con.execute(f"SELECT {', '.join(RESPONSE_COLS)} FROM sg_logs_response WHERE evidence_id = ? "
                      f"ORDER BY response_index", [eid])
    stored = [dict(zip(RESPONSE_COLS, r)) for r in cur.fetchall()]
    if len(stored) != len(rows):
        out.append(f"evidence {eid}: the store has {len(stored):,} response row(s), the evidence file gives "
                   f"{len(rows):,}")
    bad: dict[str, list[int]] = {}
    for a, b in zip(stored, rows):
        for c in RESPONSE_COLS:
            if not _same(a[c], b.get(c)):
                bad.setdefault(c, []).append(b["response_index"])
    for c, ris in bad.items():
        what = ("no longer match the SHA-256 recorded for their bytes" if c == "response_sha256"
                else f"differ in {c} from what the evidence file and the files read with it give")
        out.append(f"evidence {eid}: {len(ris):,} response(s) {what} (the first: response {ris[0]})")
    have = sorted(tuple(r) for r in con.execute(
        "SELECT response_index, json_pointer, kind, reason FROM sg_logs_reject WHERE evidence_id = ?", [eid]).fetchall())
    want = sorted((x[1], x[2], x[3], x[4]) for x in rejects)
    if have != want:
        out.append(f"evidence {eid}: the rejected records in the store ({len(have):,}) differ from those the evidence "
                   f"file gives ({len(want):,})")
    for table, other, dg in (("sg_logs_message", "kind", dm), ("sg_logs_event", "message_ordinal", de)):
        sha, n = _stored_digest(con, f"SELECT ordinal, response_index, json_pointer, {other}, row_sha256 FROM {table} "
                                     f"WHERE evidence_id = ? ORDER BY ordinal", eid)
        if n != dg.rows or sha != dg.h.hexdigest():
            out.append(f"evidence {eid}: the {table} rows ({n:,}) differ from the records the evidence file gives "
                       f"({dg.rows:,}) in number, order, place or content")
    return out


def _number_texts(con, table: str, eid: int) -> list[str]:
    """[ordinals, number texts] as two JSON arrays: number_texts of each stored record of ``table`` that has them,
    taken from its stored JSON as intake takes them from the record it read."""
    ords, texts = [], []
    cur = con.execute(f"SELECT ordinal, CAST(raw AS VARCHAR) FROM {table} WHERE evidence_id = ? AND "
                      f"{number_candidates_sql('raw')}", [eid])
    while rows := cur.fetchmany(10_000):
        for ordinal, raw in rows:
            try:
                t = number_texts(R.loads(raw))
            except (ValueError, RecursionError):   # a stored record changed so that it no longer reads
                t = None                           # (its row_sha256 check fails)
            if t is not None:
                ords.append(ordinal)
                texts.append(t)
    return [json.dumps(ords), json.dumps(texts)]


_NUMS = ("(SELECT unnest(from_json(?, '[\"BIGINT\"]')) AS n_ordinal, unnest(from_json(?, '[\"VARCHAR\"]')) AS nums) "
         "n")


def verify_store(con, case, entry: dict) -> list[str]:
    """Row counts; per record: record_id, sha256(raw) = row_sha256, each stored field against its derivation from
    raw (the SQL intake used, with the number texts taken from raw again), ordinals unique. Then the evidence file and
    the files read with it are read again as intake reads them: every stored response row (its bytes' offset, length
    and SHA-256, kind, HTTP status, window, statuses, subuser, limit, message count, full page and the rest), the
    rejected records, and the number, order, place and SHA-256 of the message and event records must be what they
    give now."""
    eid = entry["evidence_id"]
    problems = check_store(con, [entry])
    if problems and any("has no" in p for p in problems):
        return problems
    repeated = entry.get("same_content_as") is not None
    lo, hi = _bounds(entry)
    rid = record_id_sql(entry["sha256"], eid, repeated)
    mf = message_fields(entry.get("assume_tz") or "UTC", lo, hi, n="n.nums")
    checks = {"sha256(CAST(raw AS VARCHAR)) <> row_sha256": "row_sha256", f"record_id <> {rid}": "record_id"}
    checks.update({f"{c} IS DISTINCT FROM {e}": c for c, e in mf.items()})
    bad = con.execute(f"SELECT {', '.join(f'count(*) FILTER (WHERE {c})' for c in checks)} FROM sg_logs_message "
                      f"LEFT JOIN {_NUMS} ON n.n_ordinal = sg_logs_message.ordinal WHERE evidence_id = ?",
                      _number_texts(con, "sg_logs_message", eid) + [eid]).fetchone()
    for (c, name), n in zip(checks.items(), bad):
        if n:
            problems.append(f"evidence {eid}: {n:,} message record(s) fail the check of {name}")
    ef = event_fields(lo, hi, "m.sg_message_id", "e.raw", n="n.nums")
    rid_e = record_id_sql(entry["sha256"], eid, repeated, "e.ordinal")
    checks = {"sha256(CAST(e.raw AS VARCHAR)) <> e.row_sha256": "row_sha256", f"e.record_id <> {rid_e}": "record_id",
              "m.ordinal IS NULL": "message_ordinal"}
    checks.update({f"e.{c} IS DISTINCT FROM {x}": c for c, x in ef.items()})
    bad = con.execute(f"SELECT {', '.join(f'count(*) FILTER (WHERE {c})' for c in checks)} FROM sg_logs_event e "
                      f"LEFT JOIN sg_logs_message m ON m.evidence_id = e.evidence_id AND m.ordinal = e.message_ordinal "
                      f"LEFT JOIN {_NUMS} ON n.n_ordinal = e.ordinal WHERE e.evidence_id = ?",
                      _number_texts(con, "sg_logs_event", eid) + [eid]).fetchone()
    for (c, name), n in zip(checks.items(), bad):
        if n:
            problems.append(f"evidence {eid}: {n:,} event record(s) fail the check of {name}")
    dup = con.execute("""SELECT count(*) - count(DISTINCT ordinal) FROM (
                             SELECT ordinal FROM sg_logs_message WHERE evidence_id = ?
                             UNION ALL SELECT ordinal FROM sg_logs_event WHERE evidence_id = ?)""", [eid, eid]).fetchone()[0]
    if dup:
        problems.append(f"evidence {eid}: {dup:,} record number(s) used twice")
    problems += _compare_responses(con, case, entry)
    return problems
