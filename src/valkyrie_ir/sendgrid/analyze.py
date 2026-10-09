"""Deterministic SendGrid analyses over the case store (no LLM involved).

Everything here reads the store and the manifest; nothing is inferred beyond what the rows show. Where a question
cannot be answered from the evidence the result says so explicitly ("not evaluable", "not in this export"), never
as an empty list or a zero. Every ORDER BY ends in a unique key, so re-running on the same store gives the same
output.
"""

import ipaddress
from datetime import datetime, timedelta, timezone

from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.sendgrid.schema import ACTIVITY_CSV_CAP, ALIASES

POP_FIELDS = ("api_key_id", "credential_id", "originating_ip", "outbound_ip", "message_id", "recv_message_id",
              "email", "from_addr", "subject")
MAX_GAP_SPAN = timedelta(days=400)
PLAUSIBLE_FROM = datetime(2009, 1, 1)
REQUEST_KEY = "coalesce(nullif(recv_message_id, ''), msg_root)"
EMAIL_TOKEN = "[^\\s<>()\\[\\]\"'',;:]*[@＠][^\\s<>()\\[\\]\"'',;:]+"   # SQL literal body; '' is one quote


def _iso(dt) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, datetime):
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + (f".{dt.microsecond:06d}" if dt.microsecond else "") + "Z"
    return str(dt)


def _parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.strptime(s.replace("Z", "")[:19], "%Y-%m-%dT%H:%M:%S")


def _rows(con, sql: str, params=None) -> list[dict]:
    cur = con.execute(sql, params or [])
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _fix_times(rows: list[dict], *keys) -> list[dict]:
    for r in rows:
        for k in keys:
            r[k] = _iso(r.get(k))
    return rows


def _ranges(minutes: list[datetime]) -> list[dict]:
    out = []
    for m in minutes:
        if out and m - out[-1]["_last"] == timedelta(minutes=1):
            out[-1]["_last"] = m
        else:
            out.append({"_first": m, "_last": m})
    return [{"from_utc": _iso(r["_first"]), "to_utc": _iso(r["_last"] + timedelta(minutes=1)),
             "minutes": int((r["_last"] - r["_first"]).total_seconds() // 60) + 1} for r in out]


def ip_class(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return "not an IP address"
    kind = f"IPv{ip.version}"
    if ip.is_loopback:
        return f"{kind} loopback"
    if ip.is_private:
        return f"{kind} private or reserved"
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local:
        return f"{kind} special-purpose"
    return f"{kind} public"


# ----- scope and consistency ---------------------------------------------------------------------------------

def _activity_entries(case: Case) -> list[dict]:
    return [e for e in case.evidence if e.get("role") == "parsed" and e["source_type"] == "sendgrid-activity-csv"]


def _stats_entries(case: Case) -> list[dict]:
    return [e for e in case.evidence if e.get("role") == "parsed" and e["source_type"] == "sendgrid-stats-json"]


def prepare(case: Case, con) -> None:
    """Restrict analysis to evidence in the manifest and check the store against it before anything is computed."""
    act, sts = _activity_entries(case), _stats_entries(case)
    ids = [e["evidence_id"] for e in act + sts]
    con.execute("CREATE OR REPLACE TEMP TABLE vk_ids (evidence_id INTEGER)")
    if ids:
        con.executemany("INSERT INTO vk_ids VALUES (?)", [[i] for i in ids])
    counts = dict(con.execute("SELECT evidence_id, count(*) FROM sg_event GROUP BY 1").fetchall())
    rejects = dict(con.execute("SELECT evidence_id, count(DISTINCT line) FROM sg_reject GROUP BY 1").fetchall())
    stats = dict(con.execute("SELECT evidence_id, count(*) FROM sg_stats GROUP BY 1").fetchall())
    problems = []
    for e in act:
        eid = e["evidence_id"]
        if counts.get(eid, 0) != e.get("records_parsed"):
            problems.append(f"evidence {eid}: store has {counts.get(eid, 0):,} records, manifest says "
                            f"{e.get('records_parsed'):,}")
        if rejects.get(eid, 0) != e.get("records_rejected", 0):
            problems.append(f"evidence {eid}: store has {rejects.get(eid, 0):,} rejected records, manifest says "
                            f"{e.get('records_rejected', 0):,}")
    for e in sts:
        if stats.get(e["evidence_id"], 0) != e.get("stats_rows", 0):
            problems.append(f"evidence {e['evidence_id']}: store has {stats.get(e['evidence_id'], 0):,} statistics "
                            f"values, manifest says {e.get('stats_rows', 0):,}")
    if problems:
        raise CaseError("the evidence store does not match the manifest, so no report was written: "
                        + "; ".join(problems) + ". Run 'valkyrie-ir verify'; to rebuild, create a new case and "
                        "intake the same files.")
    con.execute("""CREATE OR REPLACE TEMP VIEW vk_event AS
                   SELECT e.* FROM sg_event e SEMI JOIN vk_ids USING (evidence_id)""")
    con.execute("""CREATE OR REPLACE TEMP VIEW vk_stats AS
                   SELECT s.* FROM sg_stats s SEMI JOIN vk_ids USING (evidence_id)""")
    con.execute("""CREATE OR REPLACE TEMP VIEW vk_reject AS
                   SELECT r.* FROM sg_reject r SEMI JOIN vk_ids USING (evidence_id)""")
    # Exact duplicates across evidence files (overlapping slices) are removed from analysis, not from the store.
    # A record is a duplicate when another file holds an identical record (same verbatim field values and column
    # names) at the same occurrence number. Identical records inside one file are all kept.
    con.execute("""
        CREATE OR REPLACE TEMP TABLE vk_dup AS
        WITH k AS (
            SELECT evidence_id, ordinal, row_sha256,
                   row_number() OVER (PARTITION BY evidence_id, row_sha256 ORDER BY ordinal) AS occ
            FROM vk_event),
        r AS (
            SELECT evidence_id, ordinal,
                   row_number() OVER (PARTITION BY row_sha256, occ ORDER BY evidence_id, ordinal) AS rk,
                   first_value(evidence_id) OVER (PARTITION BY row_sha256, occ ORDER BY evidence_id, ordinal)
                       AS dup_of_evidence_id
            FROM k)
        SELECT evidence_id, ordinal, dup_of_evidence_id FROM r WHERE rk > 1""")
    con.execute("""CREATE OR REPLACE TEMP VIEW sg_ev AS
                   SELECT e.* FROM vk_event e ANTI JOIN vk_dup d USING (evidence_id, ordinal)""")
    total, dups, kept = con.execute("""SELECT (SELECT count(*) FROM vk_event), (SELECT count(*) FROM vk_dup),
                                              (SELECT count(*) FROM sg_ev)""").fetchone()
    if kept != total - dups:
        raise CaseError(f"internal check failed: {total:,} records minus {dups:,} duplicates is not {kept:,}")
    con.execute(f"CREATE OR REPLACE TEMP MACRO vk_redact(s) AS regexp_replace(s, '{EMAIL_TOKEN}', '<email>', 'g')")
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_recipients AS
                   SELECT DISTINCT email FROM sg_ev WHERE email <> ''""")
    con.execute("""CREATE OR REPLACE TEMP MACRO vk_sender(f) AS
                   CASE WHEN lower(trim(coalesce(nullif(regexp_extract(f, '<([^<>\\s]+)>', 1), ''), f)))
                             IN (SELECT email FROM vk_recipients)
                        THEN '<recipient address withheld>' ELSE f END""")


def field_availability(case: Case) -> dict[str, dict]:
    """For each canonical field: in all, some or none of the parsed activity exports (by column mapping)."""
    act = _activity_entries(case)
    out = {}
    for f in ALIASES:
        have = [e["evidence_id"] for e in act if f in e.get("column_map", {})]
        missing = [e["evidence_id"] for e in act if f not in e.get("column_map", {})]
        out[f] = {"state": "none" if not have else ("all" if not missing else "some"),
                  "present_in": have, "missing_in": missing}
    return out


# ----- per-file coverage -------------------------------------------------------------------------------------

def file_coverage(con, entry: dict) -> dict:
    eid = entry["evidence_id"]
    has_event = "event" in entry.get("column_map", {})
    base = _rows(con, """
        SELECT count(*) AS records, count(ts_utc) AS ts_parsed, min(ts_utc) AS first_all, max(ts_utc) AS last_all,
               min(ts_utc) FILTER (WHERE event = 'processed') AS first_proc,
               max(ts_utc) FILTER (WHERE event = 'processed') AS last_proc,
               count(*) FILTER (WHERE event = 'processed') AS processed,
               count(*) FILTER (WHERE ts_assumed_tz) AS ts_assumed_tz,
               count(*) FILTER (WHERE ts_utc < ? OR ts_utc > ?) AS implausible,
               list(DISTINCT ts_precision ORDER BY ts_precision) FILTER (WHERE ts_precision IS NOT NULL) AS precisions
        FROM vk_event WHERE evidence_id = ?""",
                 [PLAUSIBLE_FROM, _parse_iso(entry["intake_utc"][:19] + "Z") + timedelta(days=1), eid])[0]
    order = _rows(con, """
        SELECT count(*) FILTER (WHERE ts_utc > prev) AS up, count(*) FILTER (WHERE ts_utc < prev) AS down
        FROM (SELECT ts_utc, lag(ts_utc) OVER (ORDER BY ordinal) AS prev FROM vk_event WHERE evidence_id = ?)""",
                  [eid])[0]
    rejects = _rows(con, """SELECT line, list(DISTINCT error_type ORDER BY error_type) AS errors FROM vk_reject
                            WHERE evidence_id = ? GROUP BY line ORDER BY line""", [eid])
    rejected = len(rejects)
    total = base["records"] + rejected
    use_proc = has_event and base["processed"] > 0
    first = base["first_proc"] if use_proc else base["first_all"]
    last = base["last_proc"] if use_proc else base["last_all"]
    basis = "'processed' (send) events" if use_proc else "all events"
    out = {
        "evidence_id": eid,
        "records_parsed": base["records"],
        "records_rejected": rejected,
        "rejected_lines": [{"csv_line": r["line"], "errors": r["errors"]} for r in rejects],
        "records_total": total,
        "lines_unaccounted": entry.get("lines_unaccounted", 0),
        "line_stats": entry.get("line_stats"),
        "ts_unparsed": base["records"] - base["ts_parsed"],
        "ts_assumed_tz": base["ts_assumed_tz"],
        "ts_implausible": base["implausible"],
        "assume_tz": entry.get("assume_tz"),
        "ts_precisions": base["precisions"] or [],
        "span_basis": basis,
        "first_utc": _iso(first), "last_utc": _iso(last),
        "all_events_first_utc": _iso(base["first_all"]), "all_events_last_utc": _iso(base["last_all"]),
        "processed_records": base["processed"] if has_event else None,
        "fields_not_in_export": entry.get("fields_not_in_export", []),
        "key_fields_not_in_export": entry.get("key_fields_not_in_export", []),
        "duplicate_header_names": entry.get("duplicate_header_names", []),
        "filter": entry.get("filter"),
    }
    if order["down"] == 0 and order["up"] > 0:
        out["sort_order"] = "ascending by time"
    elif order["up"] == 0 and order["down"] > 0:
        out["sort_order"] = "descending by time"
    elif order["up"] == 0 and order["down"] == 0:
        out["sort_order"] = "single timestamp or no parsed timestamps"
    else:
        out["sort_order"] = f"unsorted ({order['down']:,} backward steps, {order['up']:,} forward steps)"

    findings = []
    if total == 0:
        findings.append("The export holds no records." + (" Its whole requested window is missing from the "
                                                           "evidence." if entry.get("requested_start") else ""))
    if rejected:
        findings.append(f"{rejected:,} record(s) could not be parsed and are excluded from analysis; their CSV line "
                        f"numbers are listed and their text, up to DuckDB's limit, is kept in table sg_reject.")
    if out["lines_unaccounted"]:
        findings.append(f"{out['lines_unaccounted']:,} line(s) of the file were accepted at intake as not accounted "
                        f"for by parsed or rejected records (--accept-unaccounted-lines). Records were probably "
                        f"swallowed, so counts, the cap check and the edges are lower bounds.")
    if not has_event:
        findings.append("The export has no event column: send ('processed') counts, the send-based edges and "
                        "per-event results are not evaluable. If a column holds the event type, re-intake with "
                        "--map COLUMN=event in a new case.")
    if out["key_fields_not_in_export"]:
        findings.append(f"Key fields not in this export: {', '.join(out['key_fields_not_in_export'])}. Results that "
                        f"depend on them are marked 'not in this export'.")
    if base["records"] and out["ts_unparsed"] == base["records"]:
        findings.append("No record has a parseable timestamp, so nothing time-based can be evaluated. Check the "
                        "timestamp column and use --ts-format or --assume-tz in a new case.")
    elif out["ts_unparsed"]:
        findings.append(f"{out['ts_unparsed']:,} record(s) have a timestamp that could not be parsed; they are "
                        f"counted but absent from every time-based result.")
    if base["ts_assumed_tz"]:
        findings.append(f"{base['ts_assumed_tz']:,} timestamp(s) carry no time zone and were read as "
                        f"{entry.get('assume_tz')}; confirm the export's time zone.")
    if base["implausible"]:
        findings.append(f"{base['implausible']:,} timestamp(s) fall before 2009 or after the intake date; check the "
                        f"timestamp column.")
    if out["duplicate_header_names"]:
        findings.append(f"Repeated column names: {', '.join(out['duplicate_header_names'])}. The first occurrence "
                        f"is used; every value is kept in the raw record.")
    cap = None
    if total == ACTIVITY_CSV_CAP:
        cap = "equal"
        findings.append(f"The record count equals the documented {ACTIVITY_CSV_CAP:,}-event export cap: this export "
                        f"is truncated.")
    elif ACTIVITY_CSV_CAP * 0.99 <= total < ACTIVITY_CSV_CAP:
        cap = "near"
        findings.append(f"The record count is within 1% of the documented {ACTIVITY_CSV_CAP:,}-event cap: treat "
                        f"the export as possibly truncated.")
    out["cap"] = cap

    rs, re_ = _parse_iso(entry.get("requested_start")), _parse_iso(entry.get("requested_end"))
    edges = {"requested_start_utc": entry.get("requested_start"), "requested_end_utc": entry.get("requested_end"),
             "basis": basis}
    if not rs and not re_:
        edges["missing"] = "not evaluable"
        findings.append("No requested window was recorded (--requested-start/--requested-end), so the export's edges "
                        "cannot be checked against what was asked for. Add it with 'valkyrie-ir evidence annotate'.")
    elif not first:
        edges["missing"] = "whole window" if total == 0 else "not evaluable"
        if total:
            findings.append("A requested window was recorded, but no record has a parseable timestamp to compare "
                            "with it.")
    else:
        window = (re_ - rs).total_seconds() if rs and re_ else None
        tol = max(120.0, window * 0.01) if window else 120.0
        start_gap = (first - rs).total_seconds() if rs else None
        end_gap = (re_ - last).total_seconds() if re_ else None
        edges.update({"start_gap_seconds": start_gap, "end_gap_seconds": end_gap, "tolerance_seconds": tol})
        if (start_gap is not None and start_gap < -tol) or (end_gap is not None and end_gap < -tol):
            findings.append(f"Some {basis} fall outside the requested window, or the recorded window is wrong.")
        short_start = start_gap is not None and start_gap > tol
        short_end = end_gap is not None and end_gap > tol
        if cap and short_end and not short_start:
            edges["missing"] = "end"
            findings.append(f"The export covers the START of the requested window. Everything after {_iso(last)} up "
                            f"to {entry['requested_end']} ({end_gap / 3600:,.1f} h) is missing from this file "
                            f"(judged on {basis}).")
        elif cap and short_start and not short_end:
            edges["missing"] = "start"
            findings.append(f"The export covers the END of the requested window. Everything from "
                            f"{entry['requested_start']} up to {_iso(first)} ({start_gap / 3600:,.1f} h) is missing "
                            f"from this file (judged on {basis}).")
        elif cap and short_start and short_end:
            edges["missing"] = "both"
            findings.append("Both edges fall short of the requested window and the count is at the cap.")
        elif cap:
            edges["missing"] = "unknown"
            findings.append("The edges match the requested window although the count is at the cap: which events "
                            "are missing cannot be told from this file.")
        elif short_start or short_end:
            edges["missing"] = "unknown"
            findings.append(f"The {basis} start or end well inside the requested window. Either nothing was sent at "
                            f"the edges or the export is incomplete; this file alone cannot tell which.")
        else:
            edges["missing"] = "none detected"
    if use_proc and base["last_all"] and base["last_all"] > base["last_proc"]:
        later = con.execute("""SELECT count(*) FROM vk_event WHERE evidence_id = ? AND ts_utc > ?""",
                            [eid, base["last_proc"]]).fetchone()[0]
        edges["non_send_events_after_last_send"] = later
    out["edges"] = edges

    gaps = []
    lo = max(first, rs) if first and rs else first
    hi = min(last, re_) if last and re_ else last
    if rs and re_ and first:
        lo, hi = rs, re_ - timedelta(seconds=1)
    if lo and hi and lo <= hi:
        if hi - lo > MAX_GAP_SPAN:
            findings.append("The time span exceeds 400 days; the minute-gap check was skipped (check for bad "
                            "timestamps).")
        else:
            gaps = _empty_minutes(con, lo, hi, "evidence_id = ?" + (" AND event = 'processed'" if use_proc else ""),
                                  [eid], table="vk_event")
            if gaps:
                findings.append(f"{sum(g['minutes'] for g in gaps):,} minute(s) between {_iso(lo)} and {_iso(hi)} "
                                f"have no {basis}, in {len(gaps):,} gap(s).")
    out["empty_minute_ranges"] = gaps
    out["findings"] = findings
    out["field_population"] = field_population(con, eid)
    return out


def _empty_minutes(con, lo: datetime, hi: datetime, where: str, params: list, table: str = "sg_ev") -> list[dict]:
    mins = [r[0] for r in con.execute(f"""
        WITH m AS (SELECT unnest(generate_series(date_trunc('minute', CAST(? AS TIMESTAMP)),
                                                 date_trunc('minute', CAST(? AS TIMESTAMP)), INTERVAL 1 MINUTE))
                          AS minute),
             c AS (SELECT DISTINCT date_trunc('minute', ts_utc) AS minute FROM {table}
                   WHERE ts_utc IS NOT NULL AND {where})
        SELECT minute FROM m ANTI JOIN c USING (minute) ORDER BY minute""", [lo, hi] + params).fetchall()]
    return _ranges(mins)


def field_population(con, eid: int) -> list[dict]:
    cols = ", ".join(
        f"count(*) FILTER (WHERE {f} <> '') AS {f}_populated, count(*) FILTER (WHERE {f} = '') AS {f}_empty, "
        f"count(*) FILTER (WHERE {f} IS NULL) AS {f}_absent" for f in POP_FIELDS)
    rows = _rows(con, f"""SELECT coalesce(event, '(no event column)') AS event, count(*) AS records, {cols}
                          FROM vk_event WHERE evidence_id = ? GROUP BY 1 ORDER BY records DESC, event""", [eid])
    out = []
    for r in rows:
        fields = {}
        for f in POP_FIELDS:
            if r[f"{f}_absent"] == r["records"]:
                fields[f] = {"state": "not_in_export"}
            else:
                fields[f] = {"state": "present", "populated": r[f"{f}_populated"], "empty": r[f"{f}_empty"]}
        out.append({"event": r["event"], "records": r["records"], "fields": fields})
    return out


# ----- across files ------------------------------------------------------------------------------------------

def cross_file(con, case: Case) -> dict:
    dup = _rows(con, """SELECT evidence_id, dup_of_evidence_id AS duplicate_of_evidence_id, count(*) AS records
                        FROM vk_dup GROUP BY 1, 2 ORDER BY 1, 2""")
    within = con.execute("""SELECT coalesce(sum(n - 1), 0) FROM (SELECT count(*) AS n FROM vk_event
                            GROUP BY evidence_id, row_sha256 HAVING count(*) > 1)""").fetchone()[0]
    semantic = con.execute("""
        SELECT coalesce(sum(n), 0) FROM (
            SELECT count(*) AS n FROM sg_ev
            WHERE message_id <> '' AND ts_utc IS NOT NULL
            GROUP BY message_id, event, ts_utc, email HAVING count(DISTINCT evidence_id) > 1)""").fetchone()[0]
    spans = _rows(con, """SELECT evidence_id, min(ts_utc) AS lo, max(ts_utc) AS hi FROM vk_event
                          WHERE ts_utc IS NOT NULL GROUP BY 1 ORDER BY 1""")
    overlaps = []
    for i, a in enumerate(spans):
        for b in spans[i + 1:]:
            lo, hi = max(a["lo"], b["lo"]), min(a["hi"], b["hi"])
            if lo <= hi:
                overlaps.append({"evidence_ids": [a["evidence_id"], b["evidence_id"]], "from_utc": _iso(lo),
                                 "to_utc": _iso(hi)})
    # gaps across the whole acquisition: minutes with no send events anywhere, and time no export asked for
    act = _activity_entries(case)
    windows = [(_parse_iso(e.get("requested_start")), _parse_iso(e.get("requested_end"))) for e in act]
    have_proc = con.execute("SELECT count(*) FROM sg_ev WHERE event = 'processed' AND ts_utc IS NOT NULL").fetchone()[0]
    where = "event = 'processed'" if have_proc else "true"
    basis = "'processed' (send) events" if have_proc else "events"
    span = con.execute(f"SELECT min(ts_utc), max(ts_utc) FROM sg_ev WHERE ts_utc IS NOT NULL AND {where}").fetchone()
    complete_windows = bool(act) and all(s and e for s, e in windows)
    lo = min(s for s, _ in windows) if complete_windows else span[0]
    hi = (max(e for _, e in windows) - timedelta(seconds=1)) if complete_windows else span[1]
    combined = []
    unrequested = []
    if lo and hi and lo <= hi and hi - lo <= MAX_GAP_SPAN:
        combined = _empty_minutes(con, lo, hi, where, [])
        if complete_windows:
            iv = sorted(windows)
            cur_end = iv[0][1]
            for s, e in iv[1:]:
                if s > cur_end:
                    unrequested.append({"from_utc": _iso(cur_end), "to_utc": _iso(s),
                                        "minutes": int((s - cur_end).total_seconds() // 60)})
                cur_end = max(cur_end, e)
    return {"exact_duplicates_removed": dup, "identical_records_within_files_kept": int(within),
            "same_event_in_several_files_after_dedup": int(semantic), "time_overlaps": overlaps,
            "combined_span": {"from_utc": _iso(lo), "to_utc": _iso(hi + timedelta(seconds=1)) if hi else None,
                              "bounded_by": "requested windows" if complete_windows else f"first and last {basis}",
                              "basis": basis},
            "combined_empty_minute_ranges": combined, "unrequested_ranges": unrequested}


# ----- summaries ---------------------------------------------------------------------------------------------

def _inventory(con, sql: str, top: int, times=("first_utc", "last_utc")) -> dict:
    total = con.execute(f"SELECT count(*) FROM ({sql})").fetchone()[0]
    rows = _fix_times(_rows(con, f"{sql} LIMIT {int(top)}"), *times)
    return {"total": total, "rows": rows, "sql": sql}


def global_summary(con, top: int, avail: dict) -> dict:
    t = _rows(con, f"""
        SELECT count(*) AS records,
               count(*) FILTER (WHERE ts_utc IS NULL) AS records_without_time,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc,
               count(DISTINCT message_id) FILTER (WHERE message_id <> '') AS messages,
               count(DISTINCT message_id) FILTER (WHERE message_id <> '' AND event = 'processed') AS messages_processed,
               count(*) FILTER (WHERE event = 'processed') AS processed_records,
               count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '') AS request_keys,
               count(DISTINCT email) FILTER (WHERE email <> '') AS recipients,
               count(DISTINCT email) FILTER (WHERE email <> '' AND event = 'processed') AS recipients_processed,
               count(*) FILTER (WHERE recv_message_id <> '') AS records_with_recv_message_id,
               count(*) FILTER (WHERE url <> '' AND url_domain IS NULL) AS click_urls_unparsed
        FROM sg_ev""")[0]
    t["first_utc"], t["last_utc"] = _iso(t["first_utc"]), _iso(t["last_utc"])
    t["request_key_basis"] = ("recv_message_id (exact)" if t.pop("records_with_recv_message_id")
                              else "message_id prefix before the first '.' (heuristic)")
    events = _rows(con, "SELECT coalesce(event, '(none)') AS event, count(*) AS records FROM sg_ev "
                        "GROUP BY 1 ORDER BY 2 DESC, 1")
    cite = {}
    for label, order in (("first_processed", "ASC"), ("last_processed", "DESC")):
        r = _rows(con, f"""SELECT ts_utc, evidence_id, ordinal, record_id, ts_raw, originating_ip, message_id
                            FROM sg_ev WHERE event = 'processed' AND ts_utc IS NOT NULL
                            ORDER BY ts_utc {order}, evidence_id {order}, ordinal {order} LIMIT 1""")
        if r:
            r[0]["ts_utc"] = _iso(r[0]["ts_utc"])
            cite[label] = r[0]
    hourly = _fix_times(_rows(con, """
        WITH b AS (SELECT date_trunc('hour', min(ts_utc)) lo, date_trunc('hour', max(ts_utc)) hi FROM sg_ev
                   WHERE ts_utc IS NOT NULL),
             h AS (SELECT unnest(generate_series(b.lo, b.hi, INTERVAL 1 HOUR)) AS hour FROM b WHERE b.lo IS NOT NULL),
             c AS (SELECT date_trunc('hour', ts_utc) AS hour, count(*) AS records,
                          count(*) FILTER (WHERE event = 'processed') AS processed,
                          count(*) FILTER (WHERE event = 'delivered') AS delivered,
                          count(*) FILTER (WHERE event IN ('bounce', 'blocked')) AS bounced_or_blocked,
                          count(*) FILTER (WHERE event = 'dropped') AS dropped,
                          count(*) FILTER (WHERE event = 'spamreport') AS spam_reports
                   FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1)
        SELECT h.hour, coalesce(c.records, 0) AS records, coalesce(c.processed, 0) AS processed,
               coalesce(c.delivered, 0) AS delivered, coalesce(c.bounced_or_blocked, 0) AS bounced_or_blocked,
               coalesce(c.dropped, 0) AS dropped, coalesce(c.spam_reports, 0) AS spam_reports
        FROM h LEFT JOIN c USING (hour) ORDER BY h.hour"""), "hour")
    peak = _rows(con, """SELECT date_trunc('minute', ts_utc) AS minute, count(*) AS processed FROM sg_ev
                         WHERE event = 'processed' AND ts_utc IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1""")
    if peak:
        peak[0]["minute"] = _iso(peak[0]["minute"])
    minute_sql = """
        WITH b AS (SELECT date_trunc('minute', min(ts_utc)) lo, date_trunc('minute', max(ts_utc)) hi FROM sg_ev
                   WHERE ts_utc IS NOT NULL),
             m AS (SELECT unnest(generate_series(b.lo, b.hi, INTERVAL 1 MINUTE)) AS minute FROM b
                   WHERE b.lo IS NOT NULL AND b.hi - b.lo <= INTERVAL 400 DAY),
             c AS (SELECT date_trunc('minute', ts_utc) AS minute, count(*) AS records,
                          count(*) FILTER (WHERE event = 'processed') AS processed,
                          count(*) FILTER (WHERE event = 'delivered') AS delivered,
                          count(*) FILTER (WHERE event IN ('bounce', 'blocked')) AS bounced_or_blocked,
                          count(*) FILTER (WHERE event = 'dropped') AS dropped,
                          count(*) FILTER (WHERE event = 'deferred') AS deferred,
                          count(*) FILTER (WHERE event IN ('open', 'click')) AS opens_or_clicks,
                          count(*) FILTER (WHERE event = 'spamreport') AS spam_reports
                   FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1)
        SELECT strftime(m.minute, '%Y-%m-%dT%H:%M:00Z') AS minute_utc, coalesce(c.records, 0) AS records,
               coalesce(c.processed, 0) AS processed, coalesce(c.delivered, 0) AS delivered,
               coalesce(c.bounced_or_blocked, 0) AS bounced_or_blocked, coalesce(c.dropped, 0) AS dropped,
               coalesce(c.deferred, 0) AS deferred, coalesce(c.opens_or_clicks, 0) AS opens_or_clicks,
               coalesce(c.spam_reports, 0) AS spam_reports
        FROM m LEFT JOIN c USING (minute) ORDER BY m.minute"""
    inv = {
        "originating_ips": _inventory(con, f"""
            SELECT originating_ip AS ip, count(*) FILTER (WHERE event = 'processed') AS processed,
                   count(*) AS records, count(DISTINCT message_id) FILTER (WHERE message_id <> '') AS messages,
                   count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '') AS request_keys,
                   count(DISTINCT api_key_id) FILTER (WHERE api_key_id <> '') AS api_keys,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE originating_ip <> '' GROUP BY 1 ORDER BY processed DESC, records DESC, ip""", top),
        "api_keys": _inventory(con, """
            SELECT api_key_id, count(*) FILTER (WHERE event = 'processed') AS processed, count(*) AS records,
                   count(DISTINCT originating_ip) FILTER (WHERE originating_ip <> '') AS originating_ips,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE api_key_id <> '' GROUP BY 1 ORDER BY processed DESC, records DESC, api_key_id""", top),
        "senders": _inventory(con, """
            SELECT vk_sender(from_addr) AS from_addr, count(*) FILTER (WHERE event = 'processed') AS processed,
                   count(*) AS records, count(DISTINCT vk_redact(subject)) AS subjects,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE from_addr <> '' GROUP BY 1 ORDER BY processed DESC, records DESC, from_addr""", top),
        "subjects": _inventory(con, """
            SELECT vk_redact(subject) AS subject, count(*) FILTER (WHERE event = 'processed') AS processed,
                   count(*) AS records, min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE subject <> '' GROUP BY 1 ORDER BY processed DESC, records DESC, subject""", top),
        "link_domains": _inventory(con, """
            SELECT url_domain, count(*) AS clicks, count(DISTINCT email) FILTER (WHERE email <> '') AS recipients,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE url_domain IS NOT NULL GROUP BY 1 ORDER BY clicks DESC, url_domain""", top),
        "recipient_domains": _inventory(con, """
            SELECT email_domain AS domain, count(DISTINCT email) AS recipients,
                   count(*) FILTER (WHERE event = 'processed') AS processed,
                   count(*) FILTER (WHERE event = 'delivered') AS delivered,
                   count(*) FILTER (WHERE event IN ('bounce', 'blocked')) AS bounced_or_blocked,
                   count(*) FILTER (WHERE event = 'dropped') AS dropped,
                   count(*) FILTER (WHERE event = 'deferred') AS deferred,
                   count(*) FILTER (WHERE event = 'spamreport') AS spam_reports
            FROM sg_ev WHERE email_domain IS NOT NULL GROUP BY 1 ORDER BY processed DESC, recipients DESC, domain""",
                                        top, times=()),
        "reasons": _inventory(con, """
            SELECT coalesce(event, '(none)') AS event, vk_redact(reason) AS reason, count(*) AS records
            FROM sg_ev WHERE reason <> '' GROUP BY 1, 2 ORDER BY records DESC, event, reason""", top, times=()),
        "outbound_ips": _inventory(con, """
            SELECT outbound_ip AS ip, coalesce(outbound_ip_type, '') AS ip_type, count(*) AS records,
                   min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
            FROM sg_ev WHERE outbound_ip <> '' GROUP BY 1, 2 ORDER BY records DESC, ip, ip_type""", top),
    }
    for r in inv["originating_ips"]["rows"]:
        r["ip_class"] = ip_class(r["ip"])
    per_request = _rows(con, f"""
        SELECT count(*) AS request_keys, min(n) AS min, quantile_disc(n, 0.5) AS median,
               quantile_disc(n, 0.9) AS p90, max(n) AS max
        FROM (SELECT {REQUEST_KEY} AS k, count(DISTINCT email) AS n FROM sg_ev
              WHERE event = 'processed' AND email <> '' AND {REQUEST_KEY} <> '' GROUP BY 1)""")[0]
    return {"totals": t, "events": events, "citations": cite, "hourly": hourly, "minute_sql": minute_sql,
            "peak_processed_minute": peak[0] if peak else None, "inventories": inv,
            "recipients_per_request": per_request, "top": top, "field_availability": avail}


def reconcile_stats(con, case: Case, avail: dict) -> dict | None:
    sts = _stats_entries(case)
    if not sts:
        return None
    by_id = {e["evidence_id"]: e for e in sts}
    daily_ids = [e["evidence_id"] for e in sts if (e.get("aggregated_by") or "day") == "day"]
    notes = [
        "Stats count messages per day; activity rows are events, so the comparison counts distinct message_id "
        "values with a 'processed' event per UTC day.",
        "SendGrid does not document the time zone of the Stats API's day boundaries; a shift of hours between the "
        "two day definitions moves counts between adjacent days.",
        "A positive delta means the stats saw more messages than the exports hold. Candidate causes: export cap or "
        "slicing gaps, activity retention expiry, subusers or regions not exported, or a scope mismatch with the "
        "stats query. This tool does not choose between them.",
    ]
    skipped = [e["evidence_id"] for e in sts if e["evidence_id"] not in daily_ids]
    if skipped:
        notes.append(f"Evidence {', '.join(map(str, skipped))} hold weekly or monthly buckets and are not compared "
                     f"with daily activity.")
    for e in sts:
        if e.get("date_steps_days") and min(e["date_steps_days"]) >= 7 and e["evidence_id"] in daily_ids:
            notes.append(f"Evidence {e['evidence_id']}: dates are {min(e['date_steps_days'])} or more days apart; "
                         f"the file may hold weekly or monthly buckets although it was intaken as daily.")
        if e.get("stats_repeated_values"):
            notes.append(f"Evidence {e['evidence_id']}: {e['stats_repeated_values']} value(s) repeat a day, scope and "
                         f"metric inside one file; the repeats were added together within that file.")
    if not daily_ids or not con.execute(
            f"SELECT count(*) FROM vk_stats WHERE evidence_id IN ({','.join(map(str, daily_ids))})").fetchone()[0]:
        return {"rows": [], "conflicts": [], "notes": notes + [
            "The statistics evidence holds no daily values (empty response or wrong date range)."]}
    per_file = _rows(con, f"""
        SELECT evidence_id, day, scope_type, scope_name, metric, sum(value) AS value FROM vk_stats
        WHERE evidence_id IN ({','.join(map(str, daily_ids))}) GROUP BY ALL ORDER BY day, scope_type, scope_name,
        metric, evidence_id""")
    chosen: dict = {}
    conflicts = []
    for r in per_file:
        k = (r["day"], r["scope_type"], r["scope_name"], r["metric"])
        chosen.setdefault(k, []).append((r["value"], r["evidence_id"]))
    for k, vals in chosen.items():
        if len({v for v, _ in vals}) > 1:
            conflicts.append({"day": str(k[0]), "scope": k[1] + (f":{k[2]}" if k[2] else ""), "metric": k[3],
                              "values": [{"value": v, "evidence_id": i,
                                          "collected_utc": by_id[i].get("collected_utc")} for v, i in vals]})
    if conflicts:
        notes.append("Some day, scope and metric values differ between statistics files (for example a pull made "
                     "before the day ended). The highest value is used; the alternatives are listed as conflicts.")
    has_subuser = avail.get("subuser", {}).get("state") != "none" and con.execute(
        "SELECT count(*) FROM sg_ev WHERE subuser <> ''").fetchone()[0] > 0
    has_event = avail.get("event", {}).get("state") != "none"
    act = {(r["day"], r["subuser"]): r for r in _rows(con, """
        SELECT CAST(ts_utc AS DATE) AS day, coalesce(subuser, '') AS subuser,
               count(DISTINCT message_id) FILTER (WHERE event = 'processed' AND message_id <> '') AS processed,
               count(DISTINCT date_trunc('minute', ts_utc)) FILTER (WHERE event = 'processed') AS minutes
        FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1, 2""")}
    days_all: dict = {}
    for (d, _), r in act.items():
        agg = days_all.setdefault(d, {"processed": 0})
        agg["processed"] += r["processed"]
    minutes_all = {r["day"]: r["minutes"] for r in _rows(con, """
        SELECT CAST(ts_utc AS DATE) AS day, count(DISTINCT date_trunc('minute', ts_utc)) AS minutes FROM sg_ev
        WHERE ts_utc IS NOT NULL AND event = 'processed' GROUP BY 1""")}
    rows = []
    scopes = sorted({(k[0], k[1], k[2]) for k in chosen})
    for day, stype, sname in scopes:
        def val(metric):
            vals = chosen.get((day, stype, sname, metric))
            return max(v for v, _ in vals) if vals else None
        row = {"day": str(day), "scope": stype + (f":{sname}" if sname else ""),
               "stats_processed": val("processed"), "stats_requests": val("requests"),
               "stats_delivered": val("delivered")}
        if not has_event:
            row.update(activity_processed_messages=None, comparison="not evaluable: no event column in the exports")
        elif stype == "global":
            row["activity_processed_messages"] = days_all.get(day, {}).get("processed", 0)
            mins = minutes_all.get(day, 0)
            row["activity_minutes_with_sends"] = mins
            row["comparison"] = f"exports have send events in {mins:,} of 1,440 minutes of this UTC day"
        elif stype == "subuser" and has_subuser:
            a = act.get((day, sname))
            row["activity_processed_messages"] = a["processed"] if a else 0
            row["comparison"] = "activity filtered to this subuser"
        else:
            row.update(activity_processed_messages=None,
                       comparison=f"not comparable: the activity exports are not split by {stype}")
        if row.get("activity_processed_messages") is not None and row["stats_processed"] is not None:
            row["processed_delta"] = row["stats_processed"] - row["activity_processed_messages"]
        rows.append(row)
    return {"rows": rows, "conflicts": conflicts, "notes": notes}


def headline(case: Case, coverage: list[dict], cross: dict, summary: dict, rec: dict | None) -> list[str]:
    """The 'Read this first' list."""
    out = []
    act = _activity_entries(case)
    if not act:
        out.append("No activity export has been parsed in this case, so there is nothing to analyse. Intake the "
                   "Email Activity CSV exports with --source sendgrid-activity-csv.")
    elif not summary["totals"]["records"]:
        out.append("The activity exports hold no records, so every count below is empty, not zero activity.")
    for e in case.evidence:
        if e.get("role") in ("member-not-parsed", "member-skipped", "member-duplicate"):
            out.append(f"Evidence {e['evidence_id']} ({e['path']}) was not parsed: {e.get('reason')}.")
    for c in coverage:
        out += [f"Evidence {c['evidence_id']}: {f}" for f in c["findings"]]
    gaps = cross["combined_empty_minute_ranges"]
    if gaps:
        span = cross["combined_span"]
        mins = sum(g["minutes"] for g in gaps)
        longest = max(gaps, key=lambda g: g["minutes"])
        out.append(f"Across all exports, {mins:,} minute(s) between {span['from_utc']} and {span['to_utc']} "
                   f"(bounded by the {span['bounded_by']}) have no {span['basis']}, in {len(gaps):,} gap(s); the "
                   f"longest is {longest['from_utc']} to {longest['to_utc']} ({longest['minutes']:,} min). Missing "
                   f"slices show up here.")
    if cross["unrequested_ranges"]:
        out.append(f"{len(cross['unrequested_ranges']):,} stretch(es) of time fall between the requested windows and "
                   f"were never exported (listed in §3).")
    removed = sum(d["records"] for d in cross["exact_duplicates_removed"])
    if removed:
        out.append(f"{removed:,} record(s) appear in more than one export (overlapping slices) and are counted once.")
    if cross["same_event_in_several_files_after_dedup"]:
        out.append(f"{cross['same_event_in_several_files_after_dedup']:,} record(s) describe the same message, event, "
                   f"time and recipient in exports with different column layouts; they are not merged, so record "
                   f"counts may include both copies.")
    if summary["totals"]["click_urls_unparsed"]:
        out.append(f"{summary['totals']['click_urls_unparsed']:,} click record(s) have a URL whose host could not be "
                   f"read; they are missing from the link-domain table.")
    if rec:
        for r in rec["rows"]:
            if r["scope"] == "global" and r.get("processed_delta") is not None and r["stats_processed"]:
                share = r["activity_processed_messages"] / r["stats_processed"] * 100
                out.append(f"SendGrid statistics: {r['stats_processed']:,} messages processed on {r['day']}; the "
                           f"exports hold {r['activity_processed_messages']:,} ({share:.1f}%).")
        if rec["conflicts"]:
            out.append(f"{len(rec['conflicts']):,} statistics value(s) differ between Stats API files (§10).")
    return out


def cannot_see(case: Case, coverage: list[dict], summary: dict, avail: dict) -> list[str]:
    out = [
        "Calls to the SendGrid API that do not send mail (API key validation such as GET /v3/scopes, key creation "
        "or deletion, contact exports, settings changes) do not appear in message activity. SendGrid's support "
        "material says key audit records need higher-tier plans; ask SendGrid support for them.",
        "Who created, used or revoked an API key, and from where, beyond the originating IP recorded on send "
        "events.",
        "Events for messages or time ranges outside the exported windows, and events that arrived after each "
        "export was made.",
        "Whether delivered mail reached inboxes or was filtered by the receiving provider; 'delivered' means the "
        "receiving server accepted it.",
        "Activity that has aged out of SendGrid's Email Activity retention (3 days on Essentials, 7 on Pro, 30 "
        "with the history add-on, per third-party material) unless it was exported in time.",
    ]
    key_states = [f["fields"]["api_key_id"] for c in coverage for f in c["field_population"]]
    if avail["api_key_id"]["state"] == "none" or (key_states and all(
            s["state"] == "not_in_export" or s.get("populated", 0) == 0 for s in key_states)):
        out.append("Which API key sent each message: api_key_id is absent or empty in every exported record. Any "
                   "attribution to a key rests on the filter used to make each export (recorded in §2 and §3), "
                   "not on the rows.")
    for f in ("originating_ip", "event", "email", "message_id"):
        if avail[f]["state"] == "none":
            out.append(f"Anything that needs the {f} field: no export has such a column.")
        elif avail[f]["state"] == "some":
            out.append(f"The {f} field for evidence {', '.join(map(str, avail[f]['missing_in']))}, whose exports "
                       f"have no such column.")
    for c in coverage:
        if c["cap"]:
            out.append(f"Evidence {c['evidence_id']}: the records beyond the export cap.")
        if c["records_rejected"]:
            out.append(f"Evidence {c['evidence_id']}: {c['records_rejected']:,} record(s) that could not be parsed.")
        if c["lines_unaccounted"]:
            out.append(f"Evidence {c['evidence_id']}: records hidden in {c['lines_unaccounted']:,} unaccounted line(s).")
    for e in case.evidence:
        if e.get("role") in ("member-not-parsed", "member-skipped"):
            out.append(f"Evidence {e['evidence_id']}: the content of {e['path']} (not parsed).")
    if summary["totals"]["click_urls_unparsed"]:
        out.append("The destination of click records whose URL host could not be read.")
    return out


def analyze(case: Case, con, top: int = 25) -> dict:
    prepare(case, con)
    avail = field_availability(case)
    coverage = [file_coverage(con, e) for e in _activity_entries(case)]
    cross = cross_file(con, case)
    summary = global_summary(con, top, avail)
    rec = reconcile_stats(con, case, avail)
    tg = None
    if _activity_entries(case):
        from valkyrie_ir.sendgrid import targeting
        targeting.build(con, avail)
        tg = targeting.analyze(con, avail, top)
    return {
        "case_id": case.data["case_id"],
        "evidence": case.evidence,
        "coverage": coverage,
        "cross_file": cross,
        "summary": summary,
        "reconciliation": rec,
        "targeting": tg,
        "headline": headline(case, coverage, cross, summary, rec),
        "cannot_see": cannot_see(case, coverage, summary, avail),
        "has_activity": bool(summary["totals"]["records"]),
    }
