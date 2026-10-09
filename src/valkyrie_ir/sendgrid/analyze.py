"""Deterministic SendGrid analyses over the case store (no LLM involved).

Everything here reads the store; nothing is inferred beyond what the rows show. Where a question cannot be answered
from the evidence the result says so explicitly ("not evaluable", "not in this export"), never an empty list.
"""

import ipaddress
from datetime import datetime, timedelta, timezone

from valkyrie_ir.case import Case
from valkyrie_ir.sendgrid.schema import ACTIVITY_CSV_CAP

KEY_FIELDS = ("api_key_id", "credential_id", "originating_ip", "outbound_ip", "message_id", "recv_message_id",
              "email", "from_addr", "subject")
MAX_GAP_SPAN = timedelta(days=400)
REQUEST_KEY = "coalesce(nullif(recv_message_id, ''), msg_root)"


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
        ip = ipaddress.ip_address(value.strip())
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


def build_dedup(con) -> None:
    """Exact duplicates across evidence files (overlapping slices) are removed from analysis, not from the store.

    A record counts as a duplicate when another file holds an identical record (same verbatim field values, same
    column names) at the same occurrence number. Identical records inside one file are all kept: they can be
    distinct events with identical fields.
    """
    con.execute("""
        CREATE OR REPLACE TABLE sg_dup AS
        WITH k AS (
            SELECT record_id, evidence_id, ordinal, row_sha256,
                   row_number() OVER (PARTITION BY evidence_id, row_sha256 ORDER BY ordinal) AS occ
            FROM sg_event),
        r AS (
            SELECT record_id, evidence_id, row_sha256, occ,
                   row_number() OVER (PARTITION BY row_sha256, occ ORDER BY evidence_id, ordinal) AS rk,
                   first_value(record_id) OVER (PARTITION BY row_sha256, occ ORDER BY evidence_id, ordinal) AS kept
            FROM k)
        SELECT record_id, evidence_id, kept AS duplicate_of FROM r WHERE rk > 1""")
    con.execute("CREATE OR REPLACE VIEW sg_ev AS SELECT e.* FROM sg_event e ANTI JOIN sg_dup d USING (record_id)")


def file_coverage(con, entry: dict) -> dict:
    eid = entry["evidence_id"]
    base = _rows(con, """
        SELECT count(*) AS records, count(ts_utc) AS ts_parsed, min(ts_utc) AS first_ts, max(ts_utc) AS last_ts,
               count(*) FILTER (WHERE ts_assumed_tz) AS ts_assumed_tz,
               list(DISTINCT ts_precision) FILTER (WHERE ts_precision IS NOT NULL) AS precisions
        FROM sg_event WHERE evidence_id = ?""", [eid])[0]
    order = _rows(con, """
        SELECT count(*) FILTER (WHERE ts_utc > prev) AS up, count(*) FILTER (WHERE ts_utc < prev) AS down
        FROM (SELECT ts_utc, lag(ts_utc) OVER (ORDER BY ordinal) AS prev FROM sg_event WHERE evidence_id = ?)""",
                  [eid])[0]
    rejects = _rows(con, """SELECT line, list(DISTINCT error_type) AS errors FROM sg_reject WHERE evidence_id = ?
                            GROUP BY line ORDER BY line""", [eid])
    rejected = len(rejects)
    total = base["records"] + rejected
    first, last = base["first_ts"], base["last_ts"]
    out = {
        "evidence_id": eid,
        "records_parsed": base["records"],
        "records_rejected": rejected,
        "rejected_lines": [{"record_number": r["line"], "errors": r["errors"]} for r in rejects],
        "records_total": total,
        "physical_lines": entry.get("physical_lines"),
        "ts_unparsed": base["records"] - base["ts_parsed"],
        "ts_assumed_tz": base["ts_assumed_tz"],
        "assume_tz": entry.get("assume_tz"),
        "ts_precisions": sorted(base["precisions"] or []),
        "first_utc": _iso(first),
        "last_utc": _iso(last),
        "fields_not_in_export": entry.get("fields_not_in_export", []),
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
    if rejected:
        findings.append(f"{rejected:,} record(s) could not be parsed and are excluded from analysis; their record "
                        f"numbers are listed and the raw text is kept in the store (table sg_reject).")
    if out["ts_unparsed"]:
        findings.append(f"{out['ts_unparsed']:,} record(s) have a timestamp that could not be parsed; they are "
                        f"counted but absent from every time-based result.")
    if base["ts_assumed_tz"]:
        findings.append(f"{base['ts_assumed_tz']:,} timestamp(s) carry no time zone and were read as "
                        f"{entry.get('assume_tz')}; confirm the export's time zone.")
    if entry.get("physical_lines") is not None and entry["physical_lines"] - 1 != total:
        findings.append(f"The file has {entry['physical_lines']:,} line breaks but {total:,} records plus a header: "
                        f"some records span several lines or the file has blank or unterminated lines.")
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
    edges = {"requested_start_utc": entry.get("requested_start"), "requested_end_utc": entry.get("requested_end")}
    if rs and re_ and first and last:
        window = (re_ - rs).total_seconds()
        tol = max(120.0, window * 0.01)
        start_gap = (first - rs).total_seconds()
        end_gap = (re_ - last).total_seconds()
        edges.update({"start_gap_seconds": start_gap, "end_gap_seconds": end_gap, "tolerance_seconds": tol})
        if start_gap < -tol or end_gap < -tol:
            findings.append("Some records fall outside the requested window (SendGrid matches by message, so a "
                            "message's later events can appear), or the recorded window is wrong.")
        short_start, short_end = start_gap > tol, end_gap > tol
        if cap and short_end and not short_start:
            edges["missing"] = "end"
            findings.append(f"The export covers the START of the requested window. Everything after {_iso(last)} "
                            f"up to {entry['requested_end']} ({end_gap / 3600:,.1f} h) is missing from this file.")
        elif cap and short_start and not short_end:
            edges["missing"] = "start"
            findings.append(f"The export covers the END of the requested window. Everything from "
                            f"{entry['requested_start']} up to {_iso(first)} ({start_gap / 3600:,.1f} h) is missing "
                            f"from this file.")
        elif cap and short_start and short_end:
            edges["missing"] = "both"
            findings.append("Both edges fall short of the requested window and the count is at the cap.")
        elif cap:
            edges["missing"] = "unknown"
            findings.append("The edges match the requested window although the count is at the cap: which events "
                            "are missing cannot be told from this file.")
        elif short_start or short_end:
            edges["missing"] = "unknown"
            findings.append("The data starts or ends well inside the requested window. Either nothing was sent at "
                            "the edges or the export is incomplete; this file alone cannot tell which.")
        else:
            edges["missing"] = "none detected"
    else:
        edges["missing"] = "not evaluable"
        findings.append("No requested window was recorded at intake (--requested-start/--requested-end), so the "
                        "export's edges cannot be checked against what was asked for.")
    out["edges"] = edges

    gaps = []
    if first and last:
        if last - first > MAX_GAP_SPAN:
            findings.append("The time span exceeds 400 days; the minute-gap check was skipped (check for bad "
                            "timestamps).")
        else:
            mins = [r[0] for r in con.execute("""
                WITH b AS (SELECT date_trunc('minute', min(ts_utc)) lo, date_trunc('minute', max(ts_utc)) hi
                           FROM sg_event WHERE evidence_id = ?),
                     m AS (SELECT unnest(generate_series(b.lo, b.hi, INTERVAL 1 MINUTE)) AS minute FROM b),
                     c AS (SELECT DISTINCT date_trunc('minute', ts_utc) AS minute FROM sg_event
                           WHERE evidence_id = ? AND ts_utc IS NOT NULL)
                SELECT minute FROM m ANTI JOIN c USING (minute) ORDER BY minute""", [eid, eid]).fetchall()]
            gaps = _ranges(mins)
            if gaps:
                findings.append(f"{sum(g['minutes'] for g in gaps):,} minute(s) inside the file's span have no "
                                f"records, in {len(gaps):,} gap(s).")
    out["empty_minute_ranges"] = gaps
    out["findings"] = findings
    out["field_population"] = field_population(con, eid)
    return out


def field_population(con, eid: int) -> list[dict]:
    cols = ", ".join(
        f"count(*) FILTER (WHERE {f} <> '') AS {f}_populated, count(*) FILTER (WHERE {f} = '') AS {f}_empty, "
        f"count(*) FILTER (WHERE {f} IS NULL) AS {f}_absent" for f in KEY_FIELDS)
    rows = _rows(con, f"""SELECT coalesce(event, '(no event column)') AS event, count(*) AS records, {cols}
                          FROM sg_event WHERE evidence_id = ? GROUP BY 1 ORDER BY records DESC""", [eid])
    out = []
    for r in rows:
        fields = {}
        for f in KEY_FIELDS:
            if r[f"{f}_absent"] == r["records"]:
                fields[f] = {"state": "not_in_export"}
            else:
                fields[f] = {"state": "present", "populated": r[f"{f}_populated"], "empty": r[f"{f}_empty"]}
        out.append({"event": r["event"], "records": r["records"], "fields": fields})
    return out


def cross_file(con) -> dict:
    dup = _rows(con, """SELECT d.evidence_id AS evidence_id, e.evidence_id AS duplicate_of_evidence_id,
                               count(*) AS records
                        FROM sg_dup d JOIN sg_event e ON e.record_id = d.duplicate_of
                        GROUP BY 1, 2 ORDER BY 1, 2""")
    within = con.execute("""SELECT coalesce(sum(n - 1), 0) FROM (SELECT count(*) AS n FROM sg_event
                            GROUP BY evidence_id, row_sha256 HAVING count(*) > 1)""").fetchone()[0]
    semantic = con.execute("""
        SELECT coalesce(sum(n), 0) FROM (
            SELECT count(*) AS n FROM sg_ev
            WHERE message_id <> '' AND ts_utc IS NOT NULL
            GROUP BY message_id, event, ts_utc, email HAVING count(DISTINCT evidence_id) > 1)""").fetchone()[0]
    spans = _rows(con, """SELECT evidence_id, min(ts_utc) AS lo, max(ts_utc) AS hi FROM sg_event
                          WHERE ts_utc IS NOT NULL GROUP BY 1 ORDER BY 1""")
    overlaps = []
    for i, a in enumerate(spans):
        for b in spans[i + 1:]:
            lo, hi = max(a["lo"], b["lo"]), min(a["hi"], b["hi"])
            if lo <= hi:
                overlaps.append({"evidence_ids": [a["evidence_id"], b["evidence_id"]], "from_utc": _iso(lo),
                                 "to_utc": _iso(hi)})
    return {"exact_duplicates_removed": dup, "identical_records_within_files_kept": int(within),
            "same_event_in_several_files_after_dedup": int(semantic), "time_overlaps": overlaps}


def global_summary(con, top: int) -> dict:
    t = _rows(con, f"""
        SELECT count(*) AS records,
               count(*) FILTER (WHERE ts_utc IS NULL) AS records_without_time,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc,
               count(DISTINCT message_id) FILTER (WHERE message_id <> '') AS messages,
               count(DISTINCT message_id) FILTER (WHERE message_id <> '' AND event = 'processed') AS messages_processed,
               count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '') AS request_keys,
               count(DISTINCT email) FILTER (WHERE email <> '') AS recipients,
               count(DISTINCT email) FILTER (WHERE email <> '' AND event = 'processed') AS recipients_processed,
               count(*) FILTER (WHERE recv_message_id <> '') AS records_with_recv_message_id
        FROM sg_ev""")[0]
    t["first_utc"], t["last_utc"] = _iso(t["first_utc"]), _iso(t["last_utc"])
    t["request_key_basis"] = ("recv_message_id (exact)" if t.pop("records_with_recv_message_id")
                              else "message_id prefix before the first '.' (heuristic)")
    events = _rows(con, "SELECT coalesce(event, '(none)') AS event, count(*) AS records FROM sg_ev "
                        "GROUP BY 1 ORDER BY 2 DESC")
    cite = {}
    for label, order in (("first_processed", "ASC"), ("last_processed", "DESC")):
        r = _rows(con, f"""SELECT ts_utc, evidence_id, ordinal, record_id, originating_ip FROM sg_ev
                            WHERE event = 'processed' AND ts_utc IS NOT NULL
                            ORDER BY ts_utc {order}, evidence_id {order}, ordinal {order} LIMIT 1""")
        if r:
            r[0]["ts_utc"] = _iso(r[0]["ts_utc"])
            cite[label] = r[0]
    hourly = _rows(con, """
        SELECT date_trunc('hour', ts_utc) AS hour, count(*) AS records,
               count(*) FILTER (WHERE event = 'processed') AS processed,
               count(*) FILTER (WHERE event = 'delivered') AS delivered,
               count(*) FILTER (WHERE event IN ('bounce', 'blocked')) AS bounced_or_blocked,
               count(*) FILTER (WHERE event = 'dropped') AS dropped,
               count(*) FILTER (WHERE event = 'spamreport') AS spam_reports
        FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1 ORDER BY 1""")
    for h in hourly:
        h["hour"] = _iso(h["hour"])
    minute = _rows(con, """SELECT date_trunc('minute', ts_utc) AS minute, coalesce(event, '(none)') AS event,
                                  count(*) AS records
                           FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1, 2 ORDER BY 1, 2""")
    peak = _rows(con, """SELECT date_trunc('minute', ts_utc) AS minute, count(*) AS processed FROM sg_ev
                         WHERE event = 'processed' AND ts_utc IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 1""")
    if peak:
        peak[0]["minute"] = _iso(peak[0]["minute"])

    ips = _rows(con, f"""
        SELECT originating_ip AS ip, count(*) AS records,
               count(*) FILTER (WHERE event = 'processed') AS processed,
               count(DISTINCT message_id) FILTER (WHERE message_id <> '') AS messages,
               count(DISTINCT {REQUEST_KEY}) FILTER (WHERE {REQUEST_KEY} <> '') AS request_keys,
               count(DISTINCT api_key_id) FILTER (WHERE api_key_id <> '') AS api_keys,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
        FROM sg_ev WHERE originating_ip <> '' GROUP BY 1 ORDER BY processed DESC, records DESC, ip""")
    for r in ips:
        r["ip_class"] = ip_class(r["ip"])
        r["first_utc"], r["last_utc"] = _iso(r["first_utc"]), _iso(r["last_utc"])
    keys = _rows(con, """
        SELECT api_key_id, count(*) AS records, count(*) FILTER (WHERE event = 'processed') AS processed,
               count(DISTINCT originating_ip) FILTER (WHERE originating_ip <> '') AS originating_ips,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
        FROM sg_ev WHERE api_key_id <> '' GROUP BY 1 ORDER BY processed DESC, records DESC""")
    for r in keys:
        r["first_utc"], r["last_utc"] = _iso(r["first_utc"]), _iso(r["last_utc"])
    senders = _rows(con, """
        SELECT from_addr, count(*) FILTER (WHERE event = 'processed') AS processed, count(*) AS records,
               count(DISTINCT subject) AS subjects, min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
        FROM sg_ev WHERE from_addr <> '' GROUP BY 1 ORDER BY processed DESC, records DESC""")
    for r in senders:
        r["first_utc"], r["last_utc"] = _iso(r["first_utc"]), _iso(r["last_utc"])
    subjects = _rows(con, """
        SELECT subject, count(*) FILTER (WHERE event = 'processed') AS processed, count(*) AS records,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
        FROM sg_ev WHERE subject <> '' GROUP BY 1 ORDER BY processed DESC, records DESC""")
    for r in subjects:
        r["first_utc"], r["last_utc"] = _iso(r["first_utc"]), _iso(r["last_utc"])
    links = _rows(con, """
        SELECT url_domain, count(*) AS clicks, count(DISTINCT email) FILTER (WHERE email <> '') AS recipients,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
        FROM sg_ev WHERE url_domain IS NOT NULL GROUP BY 1 ORDER BY clicks DESC""")
    for r in links:
        r["first_utc"], r["last_utc"] = _iso(r["first_utc"]), _iso(r["last_utc"])
    domains = _rows(con, """
        SELECT email_domain AS domain, count(DISTINCT email) AS recipients,
               count(*) FILTER (WHERE event = 'processed') AS processed,
               count(*) FILTER (WHERE event = 'delivered') AS delivered,
               count(*) FILTER (WHERE event IN ('bounce', 'blocked')) AS bounced_or_blocked,
               count(*) FILTER (WHERE event = 'dropped') AS dropped,
               count(*) FILTER (WHERE event = 'deferred') AS deferred,
               count(*) FILTER (WHERE event = 'spamreport') AS spam_reports
        FROM sg_ev WHERE email_domain IS NOT NULL GROUP BY 1 ORDER BY processed DESC, recipients DESC""")
    reasons = _rows(con, """
        SELECT event, reason, count(*) AS records FROM sg_ev
        WHERE reason <> '' GROUP BY 1, 2 ORDER BY records DESC""")
    outbound = _rows(con, """
        SELECT outbound_ip AS ip, coalesce(nullif(outbound_ip_type, ''), '') AS ip_type, count(*) AS records,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc
        FROM sg_ev WHERE outbound_ip <> '' GROUP BY 1, 2 ORDER BY records DESC""")
    for r in outbound:
        r["first_utc"], r["last_utc"] = _iso(r["first_utc"]), _iso(r["last_utc"])
    per_request = _rows(con, f"""
        SELECT count(*) AS request_keys, min(n) AS min, quantile_disc(n, 0.5) AS median,
               quantile_disc(n, 0.9) AS p90, max(n) AS max
        FROM (SELECT {REQUEST_KEY} AS k, count(DISTINCT email) AS n FROM sg_ev
              WHERE event = 'processed' AND email <> '' AND {REQUEST_KEY} <> '' GROUP BY 1)""")[0]
    return {
        "totals": t, "events": events, "citations": cite, "hourly": hourly, "minute_series": minute,
        "peak_processed_minute": peak[0] if peak else None,
        "originating_ips": ips, "api_keys": keys, "senders": senders, "subjects": subjects,
        "link_domains": links, "recipient_domains": domains, "reasons": reasons, "outbound_ips": outbound,
        "recipients_per_request": per_request, "top": top,
    }


def reconcile_stats(con) -> dict | None:
    if not con.execute("SELECT count(*) FROM sg_stats").fetchone()[0]:
        return None
    stats = _rows(con, """
        SELECT day, scope_type, scope_name,
               sum(value) FILTER (WHERE metric = 'processed') AS processed,
               sum(value) FILTER (WHERE metric = 'requests') AS requests,
               sum(value) FILTER (WHERE metric = 'delivered') AS delivered
        FROM sg_stats GROUP BY 1, 2, 3 ORDER BY 1, 2, 3""")
    act = {r["day"]: r for r in _rows(con, """
        SELECT CAST(ts_utc AS DATE) AS day,
               count(DISTINCT message_id) FILTER (WHERE event = 'processed' AND message_id <> '') AS processed,
               count(DISTINCT message_id) FILTER (WHERE event = 'delivered' AND message_id <> '') AS delivered,
               min(ts_utc) AS lo, max(ts_utc) AS hi
        FROM sg_ev WHERE ts_utc IS NOT NULL GROUP BY 1""")}
    out = []
    for s in stats:
        a = act.get(s["day"])
        row = {"day": str(s["day"]), "scope": s["scope_type"] + (f":{s['scope_name']}" if s["scope_name"] else ""),
               "stats_processed": s["processed"], "stats_requests": s["requests"],
               "stats_delivered": s["delivered"],
               "activity_processed_messages": a["processed"] if a else 0,
               "activity_delivered_messages": a["delivered"] if a else 0}
        if a:
            day0 = datetime.combine(s["day"], datetime.min.time())
            full = a["lo"] - day0 <= timedelta(minutes=1) and day0 + timedelta(days=1) - a["hi"] <= timedelta(minutes=1)
            row["activity_day_coverage"] = ("whole UTC day" if full else
                                            f"partial: {_iso(a['lo'])} to {_iso(a['hi'])}")
        else:
            row["activity_day_coverage"] = "no activity records for this UTC day"
        if s["processed"] is not None:
            row["processed_delta"] = s["processed"] - row["activity_processed_messages"]
        out.append(row)
    return {"rows": out, "notes": [
        "Stats count messages per day; activity rows are events, so the comparison counts distinct message_id "
        "values with a 'processed' (or 'delivered') event per UTC day.",
        "SendGrid does not document the time zone of the Stats API's day boundaries; a shift of hours between "
        "the two day definitions moves counts between adjacent days.",
        "A positive delta means the stats saw more messages than the exports hold. Candidate causes: export cap "
        "or slicing gaps, activity retention expiry, subusers or regions not exported, or a scope mismatch with "
        "the stats query. This tool does not choose between them.",
    ]}


def cannot_see(case: Case, coverage: list[dict], summary: dict) -> list[str]:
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
    if key_states and all(s["state"] == "not_in_export" or s.get("populated", 0) == 0 for s in key_states):
        out.append("Which API key sent each message: api_key_id is absent or empty in every exported record. Any "
                   "attribution to a key rests on the filter used to make each export (recorded in §2 and §3), "
                   "not on the rows.")
    for c in coverage:
        if c["cap"]:
            out.append(f"Evidence {c['evidence_id']}: the records beyond the export cap.")
        if c["records_rejected"]:
            out.append(f"Evidence {c['evidence_id']}: {c['records_rejected']:,} record(s) that could not be parsed.")
    if not summary["totals"]["records"]:
        out.append("No activity records were ingested.")
    return out


def analyze(case: Case, con, top: int = 25) -> dict:
    build_dedup(con)
    parsed = [e for e in case.evidence if e.get("role") == "parsed" and e["source_type"] == "sendgrid-activity-csv"]
    coverage = [file_coverage(con, e) for e in parsed]
    summary = global_summary(con, top)
    return {
        "case_id": case.data["case_id"],
        "evidence": case.evidence,
        "coverage": coverage,
        "cross_file": cross_file(con),
        "summary": summary,
        "reconciliation": reconcile_stats(con),
        "cannot_see": cannot_see(case, coverage, summary),
    }
