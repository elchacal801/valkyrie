"""Email Logs in the analysis: the projection of detail events into the activity analysis, and the block
``email_logs``: what the searches cover, the message inventory and its comparison with the activity records, send
requests from ``received`` events, and the activity records whose API key ID or client IP comes from their Email
Logs copy.

Temp tables made here (all named vk_logs_*): vk_logs_search (one row per search response, with its state),
vk_logs_err (the error message of every failed response as the reports show it), vk_logs_unmatched and
vk_logs_resp_view (the searches that do not match their request, and the view each search's messages count for),
vk_logs_msg (one row per message of the searches and subuser view), vk_logs_cover (the windows that the searches of every view and the activity
exports cover completely), vk_logs_rcopy and vk_logs_req (received events and the requests they record),
vk_logs_shown (user agents and client IP values as the reports show them), vk_logs_ipclass, vk_logs_leads (every
lead). The report's tables are written from them.
"""

from datetime import datetime, timedelta, timezone

from valkyrie_ir.sendgrid.emaillogs import mismatch as M
from valkyrie_ir.sendgrid.emaillogs import windows as W
from valkyrie_ir.sendgrid.emaillogs.checks import check_store, verify_store   # noqa: F401 (pack interface)

SOURCE_TYPE = "sendgrid-email-logs"
# Events whose ip is SendGrid's (outbound) address; on engagement events it is the recipient's.
OUTBOUND_IP_EVENTS = ("processed", "dropped", "drop", "delivered", "deferred", "bounce")
DELIVERY_EVENTS = ("delivered", "deferred", "bounce")
# Events whose useragent is the recipient's (open, click, (un)subscribe); on received it is the sending client's.
RECIPIENT_UA_EVENTS = ("open", "click", "unsubscribe", "group_unsubscribe", "group_resubscribe")
PARENT = ""
NOT_RECORDED = None
MAX_LEADS = 200
# Email Logs retention as docs/reference/sendgrid-evidence-sources.md gives it ("Retention: 30 days", an excerpt of
# SendGrid's documentation, not confirmed per plan). The part of a search's window older than this at the time the
# search was made counts as covered by no search: its messages can have expired.
RETENTION_DAYS = 30
RETENTION_NOTE = (f"Email Logs keeps {RETENTION_DAYS} days of messages according to an excerpt of SendGrid's "
                  f"documentation (not confirmed per plan): messages older than that at the time of a search are not "
                  f"in it, so the part of a search's window older than that counts as covered by no search.")


def entries(case) -> list[dict]:
    return [e for e in case.evidence if e.get("role") == "parsed" and e.get("source_type") == SOURCE_TYPE]


def _ids(es) -> str:
    return ", ".join(str(int(e["evidence_id"])) for e in es) or "NULL"


def _sha_ranks(es) -> str:
    """(evidence_id, rank of its file SHA-256) rows, so that the copy kept does not depend on the intake order."""
    order = sorted(es, key=lambda e: (e.get("sha256") or "", e["evidence_id"]))
    return ", ".join(f"({int(e['evidence_id'])}, {i})" for i, e in enumerate(order)) or "(NULL, NULL)"


def _lst(xs) -> str:
    return ", ".join(f"'{x}'" for x in xs)


# ----- projection -------------------------------------------------------------------------------------------------

_EVENT_KEY = ("CASE WHEN coalesce({p}sg_event_id, '') <> '' THEN {p}sg_event_id || chr(1) || {p}event || chr(1) "
              "|| coalesce({p}email, '') || chr(1) || coalesce({p}ts_raw, '') ELSE 'raw:' || {p}row_sha256 END")


def kept_events_sql(case) -> str:
    """The detail events other than 'received' of the case's Email Logs evidence, one row per event: the same
    event in several details (the same message pulled again, in one file or several) is kept once, the copy in the
    file with the lowest SHA-256 (then the lowest evidence number and record number). Events are the same when they
    have the same message ID and either the same sg_event_id, event name, recipient and timestamp, or (without an
    sg_event_id) the same canonical record; the n-th such event of one response matches the n-th of another, so
    repeats inside one response are all kept."""
    es = [e for e in entries(case) if "column_map" in e]
    return f"""
        SELECT * EXCLUDE (k_occ, sha_rank) FROM (
            SELECT e.*, r.sha_rank,
                   row_number() OVER (PARTITION BY e.evidence_id, e.response_index, e.sg_message_id,
                                                   {_EVENT_KEY.format(p='e.')} ORDER BY e.ordinal) AS k_occ
            FROM sg_logs_event e JOIN (VALUES {_sha_ranks(es)}) r(evidence_id, sha_rank) USING (evidence_id)
            WHERE e.evidence_id IN ({_ids(es)}) AND e.event <> 'received')
        QUALIFY row_number() OVER (PARTITION BY sg_message_id, {_EVENT_KEY.format(p='')}, k_occ
                                   ORDER BY sha_rank, evidence_id, ordinal) = 1"""


def received_sql() -> str:
    """Per detail message: its received events, and their request ID, API key ID and client IP when they agree."""
    return """
        SELECT evidence_id, message_ordinal, count(*) AS n,
               count(DISTINCT recv_msgid) FILTER (WHERE recv_msgid <> '') AS n_ids,
               min(recv_msgid) FILTER (WHERE recv_msgid <> '') AS recv_msgid,
               count(DISTINCT api_key_id) FILTER (WHERE api_key_id <> '') AS n_keys,
               min(api_key_id) FILTER (WHERE api_key_id <> '') AS api_key_id,
               bool_or(api_key_id = '') AS key_empty,
               count(DISTINCT client_ip) FILTER (WHERE client_ip <> '') AS n_ips,
               min(client_ip) FILTER (WHERE client_ip <> '') AS client_ip
        FROM sg_logs_event WHERE event = 'received' GROUP BY 1, 2"""


def projection_sql(case) -> str | None:
    """The detail events (not 'received') as activity records (sources.EVENT_COLUMNS): the message-level API key ID,
    client IP, From, subject and template of the detail on each of its events, and the request ID of its received
    event."""
    if not any("column_map" in e for e in entries(case)):
        return None
    from valkyrie_ir.sendgrid.ingest import URL_DOMAIN_SQL
    email = "coalesce(nullif(k.email, ''), m.to_email)"
    return f"""
        SELECT k.evidence_id, k.ordinal, k.record_id, k.row_sha256, k.ts_raw, k.ts_utc, k.ts_precision,
               false AS ts_assumed_tz,
               CASE WHEN k.event = 'drop' THEN 'dropped' ELSE k.event END AS event,
               k.sg_message_id AS message_id,
               CASE WHEN coalesce(k.sg_message_id, '') = '' THEN NULL ELSE split_part(k.sg_message_id, '.', 1) END
                   AS msg_root,
               CASE WHEN r.n_ids = 1 THEN r.recv_msgid END AS recv_message_id,
               coalesce(nullif(m.api_key_id, ''), CASE WHEN r.n_keys = 1 THEN r.api_key_id END, m.api_key_id,
                        CASE WHEN r.key_empty THEN '' END) AS api_key_id,
               NULL AS credential_id,
               {email} AS email,
               nullif(regexp_extract({email}, '@([^@\\s<>|`"]+)$', 1), '') AS email_domain,
               m.from_email AS from_addr, m.subject AS subject,
               coalesce(nullif(m.client_ip, ''), CASE WHEN r.n_ips = 1 THEN r.client_ip END, m.client_ip)
                   AS originating_ip,
               CASE WHEN k.event IN ({_lst(OUTBOUND_IP_EVENTS)}) AND coalesce(k.ip, '') <> '' THEN k.ip
                    WHEN k.event IN ({_lst(DELIVERY_EVENTS)}) THEN m.outbound_ip END AS outbound_ip,
               CASE WHEN k.event IN ({_lst(DELIVERY_EVENTS)}) AND coalesce(m.outbound_ip, '') <> ''
                         AND (coalesce(k.ip, '') = '' OR k.ip = m.outbound_ip) THEN m.outbound_ip_type END
                   AS outbound_ip_type,
               coalesce(nullif(k.reason, ''), k.response) AS reason,
               k.url AS url, {URL_DOMAIN_SQL.format(u='k.url')} AS url_domain,
               NULL AS mx, NULL AS attempt,
               coalesce(trim(k.raw->>'$."asm_group_id"'), m.asm_group_id) AS asm_group_id,
               m.template_id AS template_id,
               coalesce(k.category, m.category) AS category,
               NULL AS subuser,
               CASE WHEN k.event IN ({_lst(RECIPIENT_UA_EVENTS)}) THEN k.useragent END AS user_agent,
               k.raw AS raw
        FROM ({kept_events_sql(case)}) k
             JOIN sg_logs_message m ON m.evidence_id = k.evidence_id AND m.ordinal = k.message_ordinal
             LEFT JOIN ({received_sql()}) r ON r.evidence_id = k.evidence_id AND r.message_ordinal = k.message_ordinal"""


# ----- helpers ----------------------------------------------------------------------------------------------------

def _rows(con, sql: str, params=None) -> list[dict]:
    cur = con.execute(sql, params or [])
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _iso(dt) -> str | None:
    from valkyrie_ir.sendgrid.analyze import _iso as iso
    return iso(dt)


def _fix(rows: list[dict], *keys) -> list[dict]:
    for r in rows:
        for k in keys:
            r[k] = _iso(r.get(k))
    return rows


def view_label(sub, names: dict) -> str:
    if sub is None:
        return "subuser not recorded"
    if sub == PARENT:
        return "parent account"
    return f"subuser {sub}" + (f" ({names[sub]})" if names.get(sub) else "")


def _subuser_names(case, con, a: dict) -> tuple[dict, set, bool]:
    """Subuser ID -> username as the reports show it (as the configuration pack shows it: an e-mail address in it as
    <email>, recipient names masked as in subjects), the subuser IDs from configuration snapshots of /v3/subusers, and
    whether a snapshot of the parent account lists the subusers completely (otherwise the account's subuser set is not
    known)."""
    if not any(e.get("role") == "parsed" and e.get("source_type") == "sendgrid-config" for e in case.evidence):
        return {}, set(), False
    from valkyrie_ir.sendgrid import analyze as A
    from valkyrie_ir.sendgrid import config
    from valkyrie_ir.sendgrid.config.intake import PARENT as CONFIG_PARENT
    from valkyrie_ir.sendgrid.config.state import COMPLETE
    rn = A.recipient_names(con)
    names, ids = {}, set()
    for s in config.subusers(con) or []:
        sid = str(s.get("id") or "").strip()
        if sid:
            ids.add(sid)
            if s.get("username"):
                names.setdefault(sid, rn.mask(str(s["username"]))[0])
    listed = any(r.get("kind") == "subuser" and r.get("view") == CONFIG_PARENT and r.get("state") == COMPLETE
                 for r in ((a.get("config") or {}).get("endpoints") or []))
    return names, ids, listed


# ----- searches and coverage ----------------------------------------------------------------------------------

def _utc(s) -> datetime | None:
    """A manifest time ('2026-10-11T15:00:00Z') as naive UTC; None when absent or not readable."""
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except (ValueError, OverflowError):
        return None


def search_times(es) -> dict:
    """evidence_id -> (collection time, intake time) of each Email Logs evidence file, as naive UTC."""
    return {e["evidence_id"]: (_utc(e.get("collected_utc")), _utc(e.get("intake_utc"))) for e in es}


def _made(r: dict, times: dict) -> tuple:
    """The latest time a search can have been made, and how that is known: the response's Date header, else the
    evidence's collection time, else its intake time. A search returns no message created after it."""
    if r["date_utc"] is not None:
        return r["date_utc"], "its Date header"
    collected, intake = times.get(r["evidence_id"], (None, None))
    if collected is not None:
        return collected, "the evidence's collection time"
    if intake is not None:
        return intake, "the evidence's intake time (no Date header or collection time is recorded)"
    return None, None


def _searches(con, ids: str, times: dict) -> list[dict]:
    rows = _rows(con, f"""
        SELECT evidence_id, response_index, kind, http_status, date_utc, subuser_id, window_lo_utc, window_lo_incl,
               window_hi_utc, window_hi_incl, statuses, other_filters, query_state, limit_value, limit_state, messages,
               full_page, error_message, request_line, records_rejected
        FROM sg_logs_response
        WHERE evidence_id IN ({ids})
              AND (kind = 'search' OR (kind = 'error' AND (query_state IS NOT NULL
                                                          OR starts_with(upper(coalesce(request_line, '')), 'POST'))))
        ORDER BY evidence_id, response_index""")
    # Responses that do not match the request recorded for them (mismatch.py), and the evidence files whose request
    # bodies therefore do not line up with their responses.
    unmatched = M.by_response(con, ids)
    body_files = M.body_files(unmatched)
    for r in rows:
        r.pop("request_line")       # read above only; a request line is in no report
        if r["window_lo_utc"] and r["window_hi_utc"]:
            r["_lo"] = W.lo_key(r["window_lo_utc"], bool(r["window_lo_incl"]))
            r["_hi"] = W.hi_key(r["window_hi_utc"], bool(r["window_hi_incl"]))
        else:
            r["_lo"] = r["_hi"] = None
        made, basis = _made(r, times) if r["kind"] != "error" else (None, None)
        # The part of a window after the search was made holds no message the search could return. The part older
        # than the retention at that time can hold messages that had expired: made is the latest time the search can
        # have been made, so only the time from made minus the retention on was kept whenever it was made.
        cut = (W.hi_key(made, False) if made is not None and r["_hi"] is not None and r["_hi"] > W.hi_key(made, False)
               else None)
        floor = W.lo_key(made - timedelta(days=RETENTION_DAYS), True) if made is not None else None
        retained = (f"Email Logs keeps {RETENTION_DAYS} days of messages, and the search was made at the latest "
                    f"{_iso(made)}, by {basis}" if made is not None else None)
        flags, not_matching = [], []
        own = unmatched.get((r["evidence_id"], r["response_index"]))
        if r["kind"] == "error":
            flags.append("failed")
        else:
            if own:
                r["_mismatch"] = True
                not_matching.append(f"does not match the request recorded for it ({'; '.join(own['reasons'])}): the "
                                    f"files read with its evidence file describe other requests, so what it covers "
                                    f"is not known")
            elif r["evidence_id"] in body_files and r["query_state"] != "not recorded":
                r["_not_trusted"] = True
                not_matching.append(f"response {body_files[r['evidence_id']]} of its evidence file does not match its "
                                    f"request body, so the file's request bodies do not line up with its responses "
                                    f"and what this search covers is not known")
            if r["full_page"]:
                flags.append("possibly truncated: split the window")
            if r["query_state"] == "not recorded":
                flags.append("window not recorded")
            elif r["query_state"] == "not understood":
                flags.append("request body not understood (its query, its subuser list, or a key other than query, "
                             "limit and subusers)")
            elif not (r["window_lo_utc"] and r["window_hi_utc"]):
                flags.append("window not bounded")
            elif r["_lo"] >= r["_hi"]:
                r["_empty"] = True
                flags.append("empty window (its lower bound is not before its upper bound): covers nothing")
            elif cut is not None and r["_lo"] >= cut:
                r["_before"] = True
                flags.append(f"made before its window starts ({_iso(made)}, by {basis}): covers nothing")
            elif made is None:
                flags.append("the time it was made is not recorded (no Date header, collection or intake time), so "
                             "what the retention leaves of its window is not known")
            elif r["_hi"] <= floor:
                r["_expired"] = (r["_lo"], r["_hi"])
                flags.append(f"its whole window is older than the retention ({retained}): covers nothing")
            if r["query_state"] == "read" and r["statuses"] is not None and not r["statuses"]:
                r["_no_status"] = True
                flags.append("its status conditions leave no status (they contradict each other): covers nothing")
            if r["limit_state"] == "not understood":
                flags.append("limit not understood (not a whole number from 1 to 1,000)")
            if r["records_rejected"]:
                r["_rejected"] = int(r["records_rejected"])
                flags.append(f"{r['_rejected']:,} of the messages it returned were rejected at intake "
                             f"(sg_logs_reject): they are in no count, so it does not cover its window completely")
        # A search that only the mismatch keeps from being complete: the mismatch changes what counts as searched.
        r["_mismatch_alone"] = bool(not_matching) and not flags
        flags = not_matching + flags
        r["complete"] = not flags
        if r["kind"] != "error" and r["limit_state"] == "above the documented maximum":
            flags.append("limit above the documented 1,000 (a response holds at most 1,000 messages)")
        if cut is not None and not r.get("_empty") and not r.get("_before"):
            r["_hi"] = cut
            r["_cut"] = True
            flags.append(f"its window ends after the search was made: covers only up to {_iso(made)} (by {basis})")
        if (floor is not None and r["kind"] != "error" and r["_lo"] is not None and r["_lo"] < floor < r["_hi"]
                and not r.get("_empty")):
            r["_expired"] = (r["_lo"], floor)
            r["_lo"] = floor
            flags.append(f"its window starts before the retention ({retained}): covers only from {W.lo_text(floor)}")
        r["state"] = "; ".join(flags) or "complete"
        if r["complete"] and flags:
            r["state"] = "complete; " + r["state"]
        r["filtered"] = r["statuses"] is not None or bool(r["other_filters"])
    return rows


def _views(searches: list[dict], names: dict) -> dict:
    """Per subuser view: the union of the windows its complete searches over every status and without other
    conditions cover, the gaps between them, and the filtered views (a status set or other conditions) on their
    own."""
    out: dict = {}
    for r in searches:
        if r["subuser_id"] is None and r["kind"] != "error" and r["query_state"] != "read":
            continue
        v = out.setdefault(r["subuser_id"], {"subuser": r["subuser_id"], "label": view_label(r["subuser_id"], names),
                                            "_all": [], "_filtered": {}, "searches": 0, "complete": 0,
                                            "truncated": 0, "failed": 0, "other": 0})
        v["searches"] += 1
        if r["kind"] == "error":
            v["failed"] += 1
        elif r["full_page"]:
            v["truncated"] += 1
        elif r["complete"]:
            v["complete"] += 1
        else:
            v["other"] += 1
        if not r["complete"]:
            continue
        if r["filtered"]:
            key = (tuple(r["statuses"] or ()), bool(r["other_filters"]))
            v["_filtered"].setdefault(key, []).append((r["_lo"], r["_hi"]))
        else:
            v["_all"].append((r["_lo"], r["_hi"]))
    for v in out.values():
        u = W.union(v["_all"])
        v["_union"] = u
        v["windows"] = [{"from_utc": W.lo_text(a), "to_utc": W.hi_text(b)} for a, b in u]
        v["gaps"] = [W.gap_text(g) for g in W.gaps(u)]
        v["covered_hours"] = round(W.seconds(u) / 3600, 2)
        v["filtered_views"] = [
            {"statuses": list(k[0]) or None, "other_conditions": k[1],
             "windows": [{"from_utc": W.lo_text(a), "to_utc": W.hi_text(b)} for a, b in W.union(ws)]}
            for k, ws in sorted(v["_filtered"].items())]
    return out


def _account_cover(views: dict, known: set) -> tuple[list, str | None]:
    """The windows every known view (the parent account and each known subuser) covers completely, and why there
    are none when there are none."""
    parent = views.get(PARENT)
    if parent is None or not parent["_union"]:
        return [], "no complete search of the parent account over every status"
    u = parent["_union"]
    missing = []
    for sid in sorted(known):
        v = views.get(sid)
        if v is None or not v["_union"]:
            missing.append(sid)
            continue
        u = W.intersect(u, v["_union"])
    if missing:
        from valkyrie_ir.sendgrid.report import code
        return [], (f"the account has subuser(s) {', '.join(code(m, 20) for m in missing[:10])}"
                    f"{' and more' if len(missing) > 10 else ''} without a complete search, and the activity exports "
                    f"are not split by subuser ID")
    if not u:
        return [], "the parent account's and the subusers' complete searches cover no common time"
    return u, None


def _error_messages(con, ids: str) -> dict:
    """(evidence, response) -> the error message of each failed response as the reports show it, also in
    vk_logs_err. Intake keeps an excerpt with e-mail-like text replaced; a recipient address in another form ('jo at
    harbor.example') becomes <email> here, and a text that still holds a recipient address or name as an output would
    show it is withheld (analyze._redact_tree with the privacy gate)."""
    from valkyrie_ir.sendgrid import analyze as A
    rows = con.execute(f"SELECT evidence_id, response_index, error_message FROM sg_logs_response "
                       f"WHERE evidence_id IN ({ids}) AND error_message IS NOT NULL").fetchall()
    out = {}
    if rows:
        names = A.recipient_names(con)
        gate = names.gate()
        out = {(e, r): A._redact_tree(m, gate, keys=names.keys) for e, r, m in rows}
    con.execute("CREATE OR REPLACE TEMP TABLE vk_logs_err (evidence_id INTEGER, response_index INTEGER, "
                "error_message VARCHAR)")
    if out:
        con.executemany("INSERT INTO vk_logs_err VALUES (?, ?, ?)", [[e, r, m] for (e, r), m in out.items()])
    return out


# ----- details ----------------------------------------------------------------------------------------------------

def _details(con, ids: str) -> dict:
    d = _rows(con, f"""
        SELECT count(*) FILTER (WHERE kind = 'detail') AS details,
               count(DISTINCT detail_message_id) FILTER (WHERE kind = 'detail') AS messages,
               count(*) FILTER (WHERE kind = 'error' AND query_state IS NULL
                                 AND starts_with(upper(coalesce(request_line, '')), 'GET')) AS failed,
               count(*) FILTER (WHERE kind = 'detail' AND events_at_cap) AS at_event_cap,
               count(*) FILTER (WHERE kind = 'detail' AND events_at_cap AND NOT has_received) AS at_cap_without_received,
               count(*) FILTER (WHERE kind = 'detail' AND NOT has_received) AS without_received,
               count(*) FILTER (WHERE kind = 'detail' AND NOT has_processed) AS without_processed,
               count(*) FILTER (WHERE kind = 'detail' AND request_mismatch IS NOT NULL) AS request_mismatch,
               count(*) FILTER (WHERE kind = 'error' AND query_state IS NULL
                                 AND coalesce(request_line, '') = '') AS failed_request_not_recorded
        FROM sg_logs_response WHERE evidence_id IN ({ids})""")[0]
    d["repeated"] = d["details"] - d["messages"]
    return d


# ----- inventory ----------------------------------------------------------------------------------------------

def other_processed_sql(case) -> str | None:
    """The analyzed 'processed' records with a copy in evidence other than Email Logs (activity exports, Event
    Webhook batches): message_id, ts_utc. None when the case holds no such evidence."""
    from valkyrie_ir.sendgrid import analyze as A
    other = [e["evidence_id"] for e in A._event_entries(case) if e.get("source_type") != SOURCE_TYPE]
    if not other:
        return None
    return f"""SELECT s.message_id, s.ts_utc FROM sg_ev s JOIN vk_keep k USING (evidence_id, ordinal)
               WHERE s.event = 'processed' AND s.message_id <> ''
                     AND list_has_any(k.evs, [{', '.join(map(str, other))}]::INTEGER[])"""


def _no_time_windows(con, ids: str, searches: list[dict]) -> dict:
    """Per view: the union of the windows (as cut at the time of the search) of the searches that returned a message
    without a usable creation time. Such a message lies in each of those windows, so an hour or day they overlap is
    counted without it."""
    rows = con.execute(f"""
        SELECT DISTINCT r.view, r.evidence_id, r.response_index
        FROM sg_logs_message m JOIN vk_logs_resp_view r USING (evidence_id, response_index)
             JOIN vk_logs_msg v ON v.view IS NOT DISTINCT FROM r.view AND v.sg_message_id = m.sg_message_id
        WHERE m.kind = 'search' AND m.evidence_id IN ({ids})
              AND v.created_utc IS NULL""").fetchall()
    by = {(s["evidence_id"], s["response_index"]): s for s in searches}
    out: dict = {}
    for view, e, i in rows:
        s = by.get((e, i))
        # The window of a search that does not match its request is not known: it marks no time.
        if s and not (s.get("_mismatch") or s.get("_not_trusted")) \
                and s["_lo"] is not None and s["_hi"] is not None and s["_lo"] < s["_hi"]:
            out.setdefault(view, []).append((s["_lo"], s["_hi"]))
    return {v: W.union(ws) for v, ws in out.items()}


SUBUSERS_NOT_LISTED = "the account's subusers are not known: no snapshot lists /v3/subusers completely"
NO_TIME = "a search over it returned messages without a usable creation time"
RETENTION_WHY = f"older than the {RETENTION_DAYS}-day Email Logs retention at the time of a search over it"
REJECTED_WHY = "a search over it returned messages that intake rejected"


def _inventory(con, case, ids: str, views: dict, known: set, names: dict, a: dict, searches: list[dict],
               listed: bool) -> dict:
    """Messages per hour (per view and status) and per UTC day of creation. A day's count is exact only when complete
    searches of every known view cover the whole day, the account's subuser set is known (a configuration snapshot
    lists /v3/subusers completely) and no search over the day returned a message without a usable creation time.
    (A search covers none of its window older than the retention at the time it was made, and a search with rejected
    messages is not complete: see _searches.) The days are those with messages, and those with a statistics or
    activity figure that a complete search of any view covers in part, or that a search's window holds where it is
    older than the retention or the search has rejected messages: 0 messages there is a measured figure (a lower
    bound unless the day's count is exact). The
    parent account's and the subusers' figures are n/a (None) for a day no complete search of theirs covers in part
    and that holds none of their messages. The messages of a search that does not match the request recorded for it
    (or whose file's request bodies do not line up) count for no view: the subuser its request body names is not
    known to be the one it read (vk_logs_resp_view)."""
    unknown = [(s["evidence_id"], s["response_index"]) for s in searches
               if s.get("_mismatch") or s.get("_not_trusted")]
    con.execute("CREATE OR REPLACE TEMP TABLE vk_logs_unmatched (evidence_id INTEGER, response_index INTEGER)")
    if unknown:
        con.executemany("INSERT INTO vk_logs_unmatched VALUES (?, ?)", unknown)
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_logs_resp_view AS
        SELECT r.evidence_id, r.response_index, r.date_utc, r.full_page,
               CASE WHEN u.response_index IS NULL THEN r.subuser_id END AS view
        FROM sg_logs_response r LEFT JOIN vk_logs_unmatched u USING (evidence_id, response_index)
        WHERE r.kind = 'search' AND r.evidence_id IN ({ids})""")
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_logs_msg AS
        SELECT r.view, m.sg_message_id,
               arg_max(m.status, (coalesce(r.date_utc, TIMESTAMP '0001-01-01 00:00:00'), m.evidence_id,
                                  m.response_index)) AS status,
               count(DISTINCT m.status) AS statuses_seen, count(*) AS copies,
               min(m.created_utc) AS created_utc, max(m.created_utc) AS created_utc_max,
               bool_or(r.full_page) AS from_full_page
        FROM sg_logs_message m JOIN vk_logs_resp_view r USING (evidence_id, response_index)
        WHERE m.kind = 'search' AND m.evidence_id IN ({ids})
        GROUP BY 1, 2""")
    tot = _rows(con, """SELECT count(*) AS rows, count(DISTINCT sg_message_id) AS messages,
                               count(*) FILTER (WHERE statuses_seen > 1) AS status_differs,
                               count(*) FILTER (WHERE copies > 1) AS seen_more_than_once,
                               count(*) FILTER (WHERE created_utc IS NULL) AS without_created
                        FROM vk_logs_msg""")[0]
    no_time = _no_time_windows(con, ids, searches) if tot["without_created"] else {}
    hours = _rows(con, """SELECT date_trunc('hour', created_utc) AS hour, view, status, count(*) AS messages
                          FROM vk_logs_msg WHERE created_utc IS NOT NULL GROUP BY ALL ORDER BY 1, 2 NULLS LAST, 3""")
    for h in hours:
        v = views.get(h["view"])
        h1 = h["hour"] + timedelta(hours=1)
        h["messages_are"] = ("exact" if v and W.covers_range(v["_union"], h["hour"], h1)
                             and not W.overlaps(no_time.get(h["view"], []), h["hour"], h1) else "lower bound")
        h["view"] = view_label(h["view"], names)
        h["hour"] = _iso(h["hour"])
    days_rows = {r["day"]: r for r in _rows(con, """
        SELECT CAST(created_utc AS DATE) AS day, count(DISTINCT sg_message_id) AS messages,
               count(DISTINCT sg_message_id) FILTER (WHERE view = '') AS parent,
               count(DISTINCT sg_message_id) FILTER (WHERE view <> '') AS subusers,
               count(DISTINCT sg_message_id) FILTER (WHERE view IS NULL) AS not_recorded
        FROM vk_logs_msg WHERE created_utc IS NOT NULL GROUP BY 1 ORDER BY 1""")}
    stats = {r["day"]: r.get("stats_processed") for r in ((a.get("reconciliation") or {}).get("rows") or [])
             if r.get("scope") == "global"}
    ev_ok = (a.get("field_availability") or {}).get("event", {}).get("state") != "none"
    mid_ok = (a.get("field_availability") or {}).get("message_id", {}).get("state") != "none"
    act = {}
    other = other_processed_sql(case)
    if ev_ok and mid_ok and other:
        act = dict(con.execute(f"""SELECT CAST(ts_utc AS DATE), count(DISTINCT message_id) FROM ({other})
                                   WHERE ts_utc IS NOT NULL GROUP BY 1""").fetchall())
    all_views = [PARENT] + sorted(known)
    searched = [v for v in views.values() if v["_union"]]
    sub_views = [v for k, v in views.items() if k not in (PARENT, None) and v["_union"]]
    parent_views = [views[PARENT]] if PARENT in views else []

    def bounds(d) -> tuple[datetime, datetime]:
        d0 = datetime(d.year, d.month, d.day)
        return d0, d0 + timedelta(days=1)

    def overlapped(vs, d) -> bool:
        return any(W.overlaps(v["_union"], *bounds(d)) for v in vs)
    # A day with a statistics or activity figure and no search message is listed when a complete search covers part
    # of it: its 0 is then measured, and sits next to that figure.
    extra = set()
    for k, n in stats.items():
        try:
            if n is not None:
                extra.add(datetime.strptime(str(k), "%Y-%m-%d").date())
        except ValueError:
            continue
    extra |= {k for k, n in act.items() if n}
    # The time a search's window holds that is older than the retention at the time of the search, and the windows of
    # the searches with rejected messages: covered by no search, so a day there is a lower bound and says why.
    expired = W.union([s["_expired"] for s in searches if s.get("_expired")])
    rejected = W.union([(s["_lo"], s["_hi"]) for s in searches if s.get("_rejected") and s["_lo"] is not None])
    for d in extra - set(days_rows):
        if overlapped(searched, d) or W.overlaps(expired, *bounds(d)) or W.overlaps(rejected, *bounds(d)):
            days_rows[d] = {"day": d, "messages": 0, "parent": 0, "subusers": 0, "not_recorded": 0}
    complete_cover, any_cover = _activity_cover(con)
    days = []
    for d in sorted(days_rows):
        r = days_rows[d]
        d0, d1 = bounds(d)
        whole = all(views.get(v) is not None and W.covers_range(views[v]["_union"], d0, d1) for v in all_views)
        why = [] if whole else [f"{view_label(v, names)} not searched completely over the whole day"
                                for v in all_views if not (views.get(v) and W.covers_range(views[v]["_union"], d0, d1))]
        gap = any(W.overlaps(u, d0, d1) for u in no_time.values())
        lead = [NO_TIME] if gap else []
        if not listed:
            lead.append(SUBUSERS_NOT_LISTED)
        if not whole and W.overlaps(expired, d0, d1):
            lead.append(RETENTION_WHY)
        if not whole and W.overlaps(rejected, d0, d1):
            lead.append(REJECTED_WHY)
        why = lead + why
        parent = r["parent"] if r["parent"] or overlapped(parent_views, d) else None
        subs = r["subusers"] if r["subusers"] or overlapped(sub_views, d) or (listed and not known) else None
        day = {"day": str(d), "messages": r["messages"], "parent": parent,
               "subusers": subs, "subuser_not_recorded": r["not_recorded"],
               "messages_are": "exact" if whole and listed and not gap else "lower bound",
               "why": "; ".join(why[:3]) + ("; and more" if len(why) > 3 else ""),
               "stats_processed": stats.get(str(d)), "activity_processed_messages": None,
               "activity_processed_are": None, "activity_covered_minutes": None}
        if ev_ok and mid_ok and other:
            # The activity exports' figure is measured only where an export covers the time (analyze.
            # covered_intervals): exact for a day covered completely, a lower bound for a day covered in part or not
            # at all that holds processed records, and n/a for a day no export covers that holds none.
            n = act.get(d, 0)
            full = W.seconds(W.intersect(complete_cover, [(W.lo_key(d0, True), W.lo_key(d1, True))]))
            part = W.seconds(W.intersect(any_cover, [(W.lo_key(d0, True), W.lo_key(d1, True))]))
            day["activity_covered_minutes"] = round(full / 60, 1)
            if full >= 86400:
                day.update(activity_processed_messages=n, activity_processed_are="exact")
            elif part > 0 or n:
                day.update(activity_processed_messages=n, activity_processed_are="lower bound")
        days.append(day)
    return {"totals": tot, "hours": hours, "days": days, "views_compared": [view_label(v, names) for v in all_views],
            "subusers_listed": listed, "activity_comparable": bool(ev_ok and mid_ok and other)}


def _activity_cover(con) -> tuple[list, list]:
    """The time the activity exports cover completely, and the time they cover at all (vk_cover, from
    analyze.covered_intervals), as window keys."""
    rows = con.execute("SELECT lo, hi, complete FROM vk_cover ORDER BY complete, lo").fetchall()
    to_keys = lambda c: [(W.lo_key(lo, True), W.hi_key(hi, False)) for lo, hi, x in rows if x == c]   # noqa: E731
    return to_keys(True), to_keys(False)


def _activity_match(con, case, cover: list, why_not: str | None, ids_logs: set) -> dict:
    """Inside the time that every known view's searches cover completely (all statuses, no other condition) and that
    the activity exports cover completely (analyze.covered_intervals): the inventory's messages with and without a
    'processed' record in the activity evidence, and the activity's processed messages that no search returned.
    Outside the exports' covered time a message without a 'processed' record shows nothing about the exports, so it
    is not counted."""
    from valkyrie_ir.sendgrid import analyze as A
    others = [e for e in A._event_entries(case) if e["evidence_id"] not in ids_logs]
    out = {"state": None, "why": None, "hours": [], "totals": None}
    if not others:
        out.update(state="not evaluable", why="the case holds no activity export or Event Webhook batch to compare "
                                              "the searches with")
        return out
    if why_not:
        out.update(state="not comparable", why=why_not)
        return out
    avail = A.field_availability(case)
    if avail["message_id"]["state"] == "none" or avail["event"]["state"] == "none":
        out.update(state="not evaluable", why="the activity evidence has no message_id or no event column")
        return out
    complete_cover, _ = _activity_cover(con)
    searched = cover
    cover = W.intersect(W.union(searched), complete_cover)
    if not cover:
        out.update(state="not comparable",
                   why=("no activity export covers completely any of the time the searches cover completely"
                        if complete_cover else "no activity export covers any time completely (Event Webhook "
                                               "batches have no covered time)"),
                   searched_hours=round(W.seconds(searched) / 3600, 2))
        return out
    con.execute("CREATE OR REPLACE TEMP TABLE vk_logs_cover (lo TIMESTAMP, lo_incl BOOLEAN, hi TIMESTAMP, "
                "hi_incl BOOLEAN)")
    con.executemany("INSERT INTO vk_logs_cover VALUES (?, ?, ?, ?)", W.rows(cover))
    inside = ("(({t} > c.lo OR (c.lo_incl AND {t} = c.lo)) AND ({t} < c.hi OR (c.hi_incl AND {t} = c.hi)))")
    hours = _rows(con, f"""
        WITH p AS (SELECT DISTINCT message_id FROM ({other_processed_sql(case)})),
             inv AS (SELECT date_trunc('hour', i.created_utc) AS hour, i.sg_message_id,
                            p.message_id IS NOT NULL AS has_activity
                     FROM vk_logs_msg i JOIN vk_logs_cover c ON {inside.format(t='i.created_utc')}
                          LEFT JOIN p ON p.message_id = i.sg_message_id),
             allinv AS (SELECT DISTINCT sg_message_id FROM vk_logs_msg),
             act AS (SELECT date_trunc('hour', e.ts_utc) AS hour, e.message_id
                     FROM ({other_processed_sql(case)}) e JOIN vk_logs_cover c ON {inside.format(t='e.ts_utc')}
                          LEFT JOIN allinv a ON a.sg_message_id = e.message_id
                     WHERE a.sg_message_id IS NULL),
             ia AS (SELECT hour, count(DISTINCT sg_message_id) AS inventory_messages,
                           count(DISTINCT sg_message_id) FILTER (WHERE has_activity) AS with_processed_record,
                           count(DISTINCT sg_message_id) FILTER (WHERE NOT has_activity) AS in_email_logs_only
                    FROM inv GROUP BY 1),
             aa AS (SELECT hour, count(DISTINCT message_id) AS in_activity_only FROM act GROUP BY 1)
        SELECT hour, coalesce(ia.inventory_messages, 0) AS inventory_messages,
               coalesce(ia.with_processed_record, 0) AS with_processed_record,
               coalesce(ia.in_email_logs_only, 0) AS in_email_logs_only,
               coalesce(aa.in_activity_only, 0) AS in_activity_only
        FROM ia FULL OUTER JOIN aa USING (hour) ORDER BY 1""")
    tot = {k: sum(r[k] for r in hours) for k in ("inventory_messages", "with_processed_record", "in_email_logs_only",
                                                 "in_activity_only")}
    out.update(state="compared", hours=_fix(hours, "hour"), totals=tot,
               windows=[{"from_utc": W.lo_text(a), "to_utc": W.hi_text(b)} for a, b in cover],
               covered_hours=round(W.seconds(cover) / 3600, 2), searched_hours=round(W.seconds(searched) / 3600, 2))
    return out


# ----- send requests -----------------------------------------------------------------------------------------

def _shown_values(con) -> None:
    """vk_logs_shown (kind, value, shown): every user agent of the send requests ('ua') and every client IP value that
    is not a plain IP address ('ip'), as the reports show it: e-mail-like text, an address written with a tight form of
    '@' and a recipient address of the case in any form the privacy module reads replaced with <email>, and a value
    that still holds a recipient address as a report would show it withheld (analyze._redact_tree with the privacy
    gate, as for the error messages of failed responses)."""
    from valkyrie_ir.sendgrid import analyze as A
    vals = con.execute("""
        SELECT DISTINCT 'ua' AS kind, useragent AS value FROM vk_logs_rcopy WHERE useragent IS NOT NULL
        UNION
        SELECT DISTINCT 'ip', client_ip FROM vk_logs_rcopy
        WHERE client_ip IS NOT NULL AND NOT regexp_full_match(client_ip, '[0-9A-Fa-f:.]*')""").fetchall()
    shown = []
    if vals:
        names = A.recipient_names(con)
        gate = names.gate()
        shown = [A._redact_tree(v, gate, keys=names.keys) for _, v in vals]
    A._json_table(con, "vk_logs_shown", {"kind": [k for k, _ in vals], "value": [v for _, v in vals], "shown": shown})


def _requests(con, case, es, ids: str, window, top: int) -> dict:
    from valkyrie_ir.sendgrid import analyze as A
    logs_ids = {e["evidence_id"] for e in es}
    other = [e["evidence_id"] for e in A._event_entries(case) if e["evidence_id"] not in logs_ids]
    act_part = ""
    if other:
        act_part = f"""
            UNION ALL BY NAME
            SELECT s.evidence_id, s.ordinal, s.record_id, s.ts_utc, nullif(s.recv_message_id, '') AS recv_msgid,
                   CAST(NULL AS VARCHAR) AS sg_event_id, s.originating_ip AS client_ip, s.user_agent AS useragent,
                   CAST(NULL AS VARCHAR) AS protocol, CAST(NULL AS BIGINT) AS recipient_count,
                   CAST(NULL AS BIGINT) AS size, s.api_key_id, CAST(NULL AS VARCHAR) AS api_version,
                   CAST(NULL AS BIGINT) AS message_ordinal, CAST(NULL AS VARCHAR) AS sg_message_id,
                   'activity record' AS source, 1000000 + s.evidence_id AS rank
            FROM sg_ev s WHERE s.event = 'received' AND s.evidence_id IN ({', '.join(map(str, other))})"""
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_logs_rcopy AS
        SELECT e.evidence_id, e.ordinal, e.record_id, e.ts_utc, nullif(e.recv_msgid, '') AS recv_msgid,
               e.sg_event_id,
               CASE WHEN coalesce(e.client_ip, '') <> '' THEN e.client_ip WHEN coalesce(m.client_ip, '') <> ''
                    THEN m.client_ip ELSE coalesce(e.client_ip, m.client_ip) END AS client_ip,
               e.useragent, e.protocol, e.recipient_count, e.size,
               CASE WHEN coalesce(e.api_key_id, '') <> '' THEN e.api_key_id WHEN coalesce(m.api_key_id, '') <> ''
                    THEN m.api_key_id ELSE coalesce(e.api_key_id, m.api_key_id) END AS api_key_id,
               e.api_version, e.message_ordinal, e.sg_message_id, 'Email Logs' AS source, r.sha_rank AS rank
        FROM sg_logs_event e JOIN (VALUES {_sha_ranks(es)}) r(evidence_id, sha_rank) USING (evidence_id)
             LEFT JOIN sg_logs_message m ON m.evidence_id = e.evidence_id AND m.ordinal = e.message_ordinal
        WHERE e.event = 'received' AND e.evidence_id IN ({ids}) {act_part}""")
    _shown_values(con)
    key = "coalesce(recv_msgid, nullif(sg_event_id, ''), 'record:' || record_id)"
    plain_ip = "regexp_full_match(k.client_ip, '[0-9A-Fa-f:.]*')"

    def one(f: str) -> str:
        return f"CASE WHEN count(DISTINCT nullif({f}, '')) = 1 THEN min(nullif({f}, '')) END AS one_{f}"

    def filled(f: str) -> str:
        return f"coalesce(nullif(k0.{f}, ''), g.one_{f}, k0.{f}) AS {f}"
    # A received copy takes the API key ID and the client IP of its message detail when it holds none itself (they
    # describe the same send request). Copies differ only when two of them hold different filled values: a copy that
    # leaves a field empty, or comes from an export without the column, is no difference; the request takes each
    # field from the copy kept for citation when that copy fills it, else the one filled value the other copies
    # agree on (one_*). place_utc: the first 'processed' event of the request's messages
    # in the analyzed records (by request ID, or by the message ID of a detail), else the received time; placed_by says
    # which ('processed' or 'received'; NULL without a usable time).
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE vk_logs_req AS
        WITH c AS (SELECT *, {key} AS req_key FROM vk_logs_rcopy),
             g AS (SELECT req_key, count(*) AS copies,
                          count(DISTINCT (evidence_id, message_ordinal)) FILTER (WHERE source = 'Email Logs')
                              AS details,
                          count(DISTINCT sg_message_id) AS messages_seen,
                          count(DISTINCT nullif(client_ip, '')) > 1 OR count(DISTINCT nullif(api_key_id, '')) > 1
                              OR count(DISTINCT nullif(useragent, '')) > 1
                              OR count(DISTINCT nullif(protocol, '')) FILTER (WHERE source = 'Email Logs') > 1
                              AS copies_differ,
                          list(DISTINCT source ORDER BY source) AS sources,
                          {one('client_ip')}, {one('api_key_id')}, {one('useragent')}, {one('protocol')},
                          {one('api_version')},
                          CASE WHEN count(DISTINCT recipient_count) = 1 THEN min(recipient_count) END
                              AS one_recipient_count,
                          CASE WHEN count(DISTINCT size) = 1 THEN min(size) END AS one_size
                   FROM c GROUP BY 1),
             i AS (SELECT DISTINCT req_key, recv_msgid, sg_message_id FROM c),
             p AS (SELECT req_key, min(ts) AS first_processed FROM (
                       SELECT i.req_key, s.ts_utc AS ts FROM i JOIN sg_ev s
                           ON coalesce(nullif(s.recv_message_id, ''), s.msg_root) = i.recv_msgid
                       WHERE s.event = 'processed' AND i.recv_msgid IS NOT NULL
                       UNION ALL
                       SELECT i.req_key, s.ts_utc FROM i JOIN sg_ev s ON s.message_id = i.sg_message_id
                       WHERE s.event = 'processed' AND coalesce(i.sg_message_id, '') <> '')
                   WHERE ts IS NOT NULL GROUP BY 1)
        SELECT k.req_key, k.ts_utc, coalesce(p.first_processed, k.ts_utc) AS place_utc,
               CASE WHEN p.first_processed IS NOT NULL THEN 'processed' WHEN k.ts_utc IS NOT NULL THEN 'received' END
                   AS placed_by, k.recv_msgid, k.client_ip,
               k.protocol, k.useragent, k.api_key_id, k.api_version, k.recipient_count, k.size, k.evidence_id,
               k.record_id, k.copies, k.details, k.messages_seen, k.copies_differ, k.sources,
               CASE WHEN k.client_ip IS NULL OR {plain_ip} THEN k.client_ip ELSE si.shown END AS client_ip_shown,
               su.shown AS useragent_shown
        FROM (SELECT k0.* REPLACE ({filled('client_ip')}, {filled('api_key_id')}, {filled('useragent')},
                                   {filled('protocol')}, {filled('api_version')},
                                   coalesce(k0.recipient_count, g.one_recipient_count) AS recipient_count,
                                   coalesce(k0.size, g.one_size) AS size),
                     g.copies, g.details, g.messages_seen, g.copies_differ, g.sources
              FROM (SELECT * FROM c QUALIFY row_number() OVER (PARTITION BY req_key
                                                               ORDER BY rank, evidence_id, ordinal) = 1) k0
                   JOIN g USING (req_key)) k
             LEFT JOIN p USING (req_key)
             LEFT JOIN vk_logs_shown su ON su.kind = 'ua' AND su.value = k.useragent
             LEFT JOIN vk_logs_shown si ON si.kind = 'ip' AND si.value = k.client_ip""")
    ips = [r[0] for r in con.execute("SELECT DISTINCT client_ip FROM vk_logs_req WHERE client_ip IS NOT NULL")
           .fetchall()]
    from valkyrie_ir.sendgrid.analyze import _json_table, ip_class
    _json_table(con, "vk_logs_ipclass", {"ip": ips, "ip_class": [ip_class(i) for i in ips]})
    tot = _rows(con, """
        SELECT count(*) AS requests, coalesce(sum(copies), 0) AS received_records,
               count(*) FILTER (WHERE copies > 1) AS repeated, count(*) FILTER (WHERE copies_differ) AS copies_differ,
               count(*) FILTER (WHERE recipient_count IS NOT NULL) AS with_recipient_count,
               sum(recipient_count) AS recipients, sum(size) AS bytes,
               count(*) FILTER (WHERE api_key_id = '') AS key_empty,
               count(*) FILTER (WHERE api_key_id IS NULL) AS key_absent,
               count(*) FILTER (WHERE useragent IS NULL OR useragent = '') AS without_user_agent,
               count(*) FILTER (WHERE ts_utc IS NULL) AS without_time,
               count(DISTINCT client_ip) FILTER (WHERE client_ip <> '') AS client_ips,
               count(DISTINCT api_key_id) FILTER (WHERE api_key_id <> '') AS api_keys,
               min(ts_utc) AS first_utc, max(ts_utc) AS last_utc,
               count(*) FILTER (WHERE list_contains(sources, 'activity record')) AS from_activity_records
        FROM vk_logs_req""")[0]
    _fix([tot], "first_utc", "last_utc")
    protocols = _rows(con, "SELECT coalesce(protocol, '(not in this source)') AS protocol, count(*) AS requests "
                           "FROM vk_logs_req GROUP BY 1 ORDER BY 2 DESC, 1")
    hours = _fix(_rows(con, """SELECT date_trunc('hour', ts_utc) AS hour, count(*) AS requests,
                                      sum(recipient_count) AS recipients,
                                      count(*) FILTER (WHERE recipient_count IS NULL) AS requests_without_count,
                                      count(DISTINCT client_ip) FILTER (WHERE client_ip <> '') AS client_ips
                               FROM vk_logs_req WHERE ts_utc IS NOT NULL GROUP BY 1 ORDER BY 1"""), "hour")
    sources_total = con.execute(f"SELECT count(*) FROM ({SOURCES_SQL})").fetchone()[0]
    sources_top = _fix(_rows(con, f"SELECT * FROM ({SOURCES_SQL}) LIMIT {int(max(top, 1))}"), "first_utc",
                       "last_utc")
    return {"totals": tot, "protocols": protocols, "hours": hours, "leads": _leads(con, window),
            "sources": {"total": sources_total, "top": sources_top}}


# Client IPs and user agents as the reports show them (vk_logs_shown): a value that is not a plain IP address, and
# every user agent, with e-mail-like text and recipient addresses replaced with <email> (client_ip_shown,
# useragent_shown).
SOURCES_SQL = """
    SELECT q.client_ip_shown AS client_ip,
           CASE WHEN coalesce(q.client_ip, '') = '' THEN 'not recorded' ELSE coalesce(c.ip_class, 'not recorded') END
               AS ip_class, q.api_key_id,
           q.useragent_shown AS useragent, q.protocol,
           count(*) AS requests, sum(q.recipient_count) AS recipients,
           count(*) FILTER (WHERE q.recipient_count IS NULL) AS requests_without_recipient_count,
           sum(q.size) AS bytes, min(q.ts_utc) AS first_utc, max(q.ts_utc) AS last_utc
    FROM vk_logs_req q LEFT JOIN vk_logs_ipclass c ON c.ip = q.client_ip
    GROUP BY 1, 2, 3, 4, 5
    ORDER BY requests DESC, first_utc NULLS LAST, client_ip NULLS LAST, api_key_id NULLS LAST, useragent NULLS LAST,
             protocol NULLS LAST"""


LEADS_TABLE = """CREATE OR REPLACE TEMP TABLE vk_logs_leads (lead VARCHAR, api_key_id VARCHAR, client_ip VARCHAR,
                  useragent VARCHAR, first_utc TIMESTAMP, last_utc TIMESTAMP, requests BIGINT, recipients HUGEINT,
                  requests_with_key_before_window BIGINT)"""
NEW_IP, KEY_NOT_EVALUABLE, UA_ONLY, NO_KEY = (
    "new client IP for this key", "key without a request before the window", "user agent seen only inside the window",
    "client IP of requests without an API key ID inside the window (not evaluable)")
NEW_IP_BY_RECEIVED, UA_BY_RECEIVED, KEY_BY_RECEIVED = (
    "client IP for this key whose requests before the window are placed by their received time (not evaluable)",
    "user agent whose requests before the window are placed by their received time (not evaluable)",
    "key whose requests before the window are all placed by their received time (not evaluable)")


def _leads(con, window) -> dict:
    """Leads, not verdicts, from the requests and the sending window (first to last 'processed' event of the
    analysis). A request is placed in time by place_utc: the first 'processed' event of its messages in the analyzed
    records, since a request is received before its messages are processed and its received time can lie before the
    window its own send opens; by its received time when the evidence holds no such event. A request placed by its
    received time before the window can therefore lie inside it, so it does not show that its key, client IP or user
    agent was used before the window: a key counts as used before the window only by a request that a 'processed'
    event places there. A key whose requests before the window are all placed by their received time, a client IP of
    a key whose requests before the window are all placed that way, and such a user agent without a request after
    the window, are listed as not evaluable instead of being taken as seen before the window. A request without a time is not placed and is counted. A request
    without an API key ID (empty or absent) inside the window cannot show whether its client IP is new for a key: such
    requests are counted, and listed per client IP, as not evaluable. User agents are evaluated only when the evidence
    holds a request placed before the window. Every lead is in vk_logs_leads (email_logs_leads.csv); the block holds the totals and
    the first MAX_LEADS of each kind."""
    con.execute(LEADS_TABLE)
    out = {"window": None, "new_client_ips": [], "new_client_ips_total": 0, "keys_not_evaluable": [],
           "keys_not_evaluable_total": 0, "requests_without_key_in_window": 0, "client_ips_without_key_in_window": 0,
           "user_agents_only_in_window": [], "user_agents_only_in_window_total": 0, "user_agents_state": None,
           "requests_not_placed": con.execute("SELECT count(*) FROM vk_logs_req WHERE place_utc IS NULL").fetchone()[0],
           "requests_placed_by_received_time": con.execute(
               "SELECT count(*) FROM vk_logs_req WHERE placed_by = 'received'").fetchone()[0],
           "requests_placed_by_received_time_before_window": None,
           "client_ips_placed_by_received_time": [], "client_ips_placed_by_received_time_total": 0,
           "keys_placed_by_received_time": [], "keys_placed_by_received_time_total": 0,
           "user_agents_placed_by_received_time": [], "user_agents_placed_by_received_time_total": 0,
           "shown_at_most": MAX_LEADS}
    if window is None:
        out["window_state"] = "not known: the activity records hold no 'processed' event"
        return out
    lo, hi, basis = window
    out["window"] = {"from_utc": _iso(lo), "to_utc": _iso(hi), "basis": basis}
    out["window_state"] = "known"
    # before: the key's requests that a 'processed' event places before the window (before it for certain);
    # before_by_received: those placed there by their received time only, which can lie inside the window.
    keys = """SELECT api_key_id, count(*) FILTER (WHERE placed_by = 'processed' AND place_utc < $lo) AS before,
                     count(*) FILTER (WHERE placed_by = 'received' AND place_utc < $lo) AS before_by_received,
                     count(*) AS requests,
                     min(ts_utc) AS first_utc, max(ts_utc) AS last_utc, sum(recipient_count) AS recipients
              FROM vk_logs_req WHERE api_key_id <> '' AND place_utc IS NOT NULL GROUP BY 1"""
    con.execute(f"""INSERT INTO vk_logs_leads (lead, api_key_id, first_utc, last_utc, requests, recipients,
                                               requests_with_key_before_window)
                    SELECT CASE WHEN before_by_received = 0 THEN '{KEY_NOT_EVALUABLE}' ELSE '{KEY_BY_RECEIVED}' END,
                           api_key_id, first_utc, last_utc, requests, recipients, 0
                    FROM ({keys}) WHERE before = 0""", {"lo": lo})
    con.execute(f"""INSERT INTO vk_logs_leads (lead, api_key_id, client_ip, first_utc, last_utc, requests, recipients,
                                               requests_with_key_before_window)
                    WITH k AS ({keys}),
                         f AS (SELECT api_key_id, client_ip, any_value(client_ip_shown) AS client_ip_shown,
                                      min(ts_utc) AS first_utc, max(ts_utc) AS last_utc, count(*) AS requests,
                                      sum(recipient_count) AS recipients
                               FROM vk_logs_req WHERE api_key_id <> '' AND client_ip <> '' AND place_utc IS NOT NULL
                               GROUP BY 1, 2 HAVING min(place_utc) >= $lo AND min(place_utc) <= $hi)
                    SELECT '{NEW_IP}', f.api_key_id, f.client_ip_shown, f.first_utc, f.last_utc, f.requests,
                           f.recipients, k.before
                    FROM f JOIN k USING (api_key_id) WHERE k.before > 0""", {"lo": lo, "hi": hi})
    # Placed by the received time before the window: the request's 'processed' time is not in the evidence and can lie
    # inside the window. Placed by a 'processed' event before the window: before it for certain.
    by_received = "placed_by = 'received' AND place_utc < $lo"
    by_processed = "placed_by = 'processed' AND place_utc < $lo"
    con.execute(f"""INSERT INTO vk_logs_leads (lead, api_key_id, client_ip, first_utc, last_utc, requests, recipients)
                    SELECT '{NEW_IP_BY_RECEIVED}', api_key_id, any_value(client_ip_shown), min(ts_utc), max(ts_utc),
                           count(*), sum(recipient_count)
                    FROM vk_logs_req WHERE api_key_id <> '' AND client_ip <> '' AND place_utc IS NOT NULL
                    GROUP BY api_key_id, client_ip
                    HAVING count(*) FILTER (WHERE {by_received}) > 0 AND count(*) FILTER (WHERE {by_processed}) = 0""",
                {"lo": lo})
    out["requests_placed_by_received_time_before_window"] = con.execute(
        "SELECT count(*) FROM vk_logs_req WHERE placed_by = 'received' AND place_utc < ?", [lo]).fetchone()[0]
    con.execute(f"""INSERT INTO vk_logs_leads (lead, client_ip, first_utc, last_utc, requests, recipients)
                    SELECT '{NO_KEY}', any_value(client_ip_shown), min(ts_utc), max(ts_utc), count(*),
                           sum(recipient_count)
                    FROM vk_logs_req
                    WHERE coalesce(api_key_id, '') = '' AND client_ip <> '' AND place_utc >= $lo AND place_utc <= $hi
                    GROUP BY client_ip""", {"lo": lo, "hi": hi})
    out["requests_without_key_in_window"], out["client_ips_without_key_in_window"] = con.execute(
        """SELECT count(*), count(DISTINCT client_ip) FILTER (WHERE client_ip <> '') FROM vk_logs_req
           WHERE coalesce(api_key_id, '') = '' AND place_utc >= ? AND place_utc <= ?""", [lo, hi]).fetchone()
    # User agents: one seen only inside the window is a lead when the evidence holds requests that a 'processed'
    # event places before the window to compare with; without any, every user agent is seen only inside it (or
    # before it only by requests that can lie inside it) and the lead says nothing.
    with_ua, before, before_by_received = con.execute(
        """SELECT count(*) FILTER (WHERE useragent <> '' AND place_utc IS NOT NULL),
                  count(*) FILTER (WHERE placed_by = 'processed' AND place_utc < $lo),
                  count(*) FILTER (WHERE placed_by = 'received' AND place_utc < $lo) FROM vk_logs_req""",
        {"lo": lo}).fetchone()
    if not with_ua:
        out["user_agents_state"] = "not evaluable: no send request that is placed in time records a user agent"
    elif not before and not before_by_received:
        out["user_agents_state"] = ("not evaluable: the evidence holds no send request placed before the sending "
                                    "window, so no user agent can have been seen before it")
    elif not before:
        out["user_agents_state"] = ("not evaluable: the send requests before the sending window are all placed by "
                                    "their received time and can lie inside it, so no user agent is known to have "
                                    "been seen before it")
    else:
        out["user_agents_state"] = "evaluated"
        con.execute(f"""INSERT INTO vk_logs_leads (lead, useragent, first_utc, last_utc, requests, recipients)
                        SELECT '{UA_ONLY}', any_value(useragent_shown), min(ts_utc), max(ts_utc), count(*),
                               sum(recipient_count)
                        FROM vk_logs_req WHERE useragent <> '' AND place_utc IS NOT NULL GROUP BY useragent
                        HAVING min(place_utc) >= $lo AND max(place_utc) <= $hi""", {"lo": lo, "hi": hi})
        con.execute(f"""INSERT INTO vk_logs_leads (lead, useragent, first_utc, last_utc, requests, recipients)
                        SELECT '{UA_BY_RECEIVED}', any_value(useragent_shown), min(ts_utc), max(ts_utc), count(*),
                               sum(recipient_count)
                        FROM vk_logs_req WHERE useragent <> '' AND place_utc IS NOT NULL GROUP BY useragent
                        HAVING count(*) FILTER (WHERE {by_received}) > 0 AND count(*) FILTER (WHERE {by_processed}) = 0
                               AND count(*) FILTER (WHERE place_utc > $hi) = 0
                               AND count(*) FILTER (WHERE place_utc >= $lo) > 0""", {"lo": lo, "hi": hi})
    order = "requests DESC, first_utc NULLS LAST, api_key_id NULLS LAST, client_ip NULLS LAST, useragent NULLS LAST"
    for key, lead, cols in (
            ("new_client_ips", NEW_IP, "api_key_id, client_ip, first_utc, last_utc, requests, recipients, "
                                       "requests_with_key_before_window"),
            ("keys_not_evaluable", KEY_NOT_EVALUABLE, "api_key_id, first_utc, last_utc, requests, recipients"),
            ("client_ips_placed_by_received_time", NEW_IP_BY_RECEIVED,
             "api_key_id, client_ip, first_utc, last_utc, requests, recipients"),
            ("keys_placed_by_received_time", KEY_BY_RECEIVED,
             "api_key_id, first_utc, last_utc, requests, recipients"),
            ("client_ips_without_key", NO_KEY, "client_ip, first_utc, last_utc, requests, recipients"),
            ("user_agents_only_in_window", UA_ONLY, "useragent, first_utc, last_utc, requests, recipients"),
            ("user_agents_placed_by_received_time", UA_BY_RECEIVED,
             "useragent, first_utc, last_utc, requests, recipients")):
        out[key + "_total"] = con.execute("SELECT count(*) FROM vk_logs_leads WHERE lead = ?", [lead]).fetchone()[0]
        out[key] = _fix(_rows(con, f"SELECT {cols} FROM vk_logs_leads WHERE lead = ? ORDER BY {order} "
                                   f"LIMIT {MAX_LEADS}", [lead]), "first_utc", "last_utc")
    return out


# ----- attribution ------------------------------------------------------------------------------------------------

def _attribution(con, case, ids_logs: set) -> dict:
    """The analyzed records whose api_key_id or originating_ip no activity copy fills and their Email Logs copy
    does: per value, the records and the 'processed' records among them. Evaluated only when the copies of one
    record were matched on message ID, event, recipient and time (vk_copy)."""
    from valkyrie_ir.sendgrid import analyze as A
    if not any("column_map" in e for e in entries(case)):
        return {"state": "not evaluable", "why": "the case holds no Email Logs message detail whose events join the "
                                                 "activity records"}
    act = [e["evidence_id"] for e in A._activity_entries(case)]
    if not act:
        return {"state": "not evaluable", "why": "the case holds no activity export"}
    if not con.execute("SELECT count(*) FROM duckdb_tables() WHERE temporary AND table_name = 'vk_copy'"
                       ).fetchone()[0]:
        return {"state": "not evaluable",
                "why": "records were not matched on message ID, event, recipient and time (an activity export has no "
                       "event or recipient column)"}
    out = {"state": "evaluated"}
    for field in ("api_key_id", "originating_ip"):
        out[field] = _rows(con, f"""
            WITH c AS (SELECT c.evidence_id, c.ordinal, c.se, c.so FROM vk_copy c),
                 a AS (SELECT c.se, c.so, bool_and(coalesce(e.{field}, '') = '') AS empty
                       FROM c JOIN vk_event e USING (evidence_id, ordinal)
                       WHERE c.evidence_id IN ({', '.join(map(str, act))}) GROUP BY 1, 2),
                 l AS (SELECT DISTINCT se, so FROM c WHERE evidence_id IN ({', '.join(map(str, sorted(ids_logs)))}))
            SELECT s.{field} AS value, count(*) AS records, count(*) FILTER (WHERE s.event = 'processed') AS processed
            FROM a JOIN l USING (se, so) JOIN sg_ev s ON s.evidence_id = a.se AND s.ordinal = a.so
            WHERE a.empty AND coalesce(s.{field}, '') <> ''
            GROUP BY 1 ORDER BY 2 DESC, 1""")
    return out


# ----- the block ---------------------------------------------------------------------------------------------------

def _window(case, con, a: dict):
    """The sending window the leads are phrased by (analyze.sending_window, shared with the other packs)."""
    from valkyrie_ir.sendgrid import analyze as A
    return A.sending_window(case, con, a)


def analyze(case, con, a: dict, top: int) -> dict | None:
    es = entries(case)
    if not es:
        return None
    ids = _ids(es)
    ids_logs = {e["evidence_id"] for e in es}
    names, cfg_ids, listed = _subuser_names(case, con, a)
    searches = _searches(con, ids, search_times(es))
    errors = _error_messages(con, ids)
    for s in searches:
        s["error_message"] = errors.get((s["evidence_id"], s["response_index"]))
    con.execute("CREATE OR REPLACE TEMP TABLE vk_logs_search (evidence_id INTEGER, response_index INTEGER, "
                "view VARCHAR, state VARCHAR)")
    if searches:
        con.executemany("INSERT INTO vk_logs_search VALUES (?, ?, ?, ?)",
                        [[s["evidence_id"], s["response_index"], view_label(s["subuser_id"], names), s["state"]]
                         for s in searches])
    views = _views(searches, names)
    # Subusers named by a search body (of a failed search too), by the request line of a message detail
    # ('?subuser=ID') or by a configuration snapshot of /v3/subusers. A failed response takes a subuser ID only from a
    # search request body, and is then one of the searches.
    from_details = {r[0] for r in con.execute(f"""SELECT DISTINCT subuser_id FROM sg_logs_response
                                                  WHERE evidence_id IN ({ids}) AND kind = 'detail'
                                                        AND coalesce(subuser_id, '') <> ''""").fetchall()}
    from_searches = {s["subuser_id"] for s in searches if s["subuser_id"]}
    known = from_searches | from_details | cfg_ids
    cover, why_not = _account_cover(views, known)
    window = _window(case, con, a)
    blk = {
        "evidence": sorted(ids_logs),
        "searches": {"total": len(searches), "complete": sum(1 for s in searches if s["complete"]),
                     "possibly_truncated": sum(1 for s in searches if s["full_page"] and s["kind"] != "error"),
                     "failed": sum(1 for s in searches if s["kind"] == "error"),
                     "window_not_recorded": sum(1 for s in searches if s["query_state"] == "not recorded"
                                                and s["kind"] != "error"),
                     "query_not_understood": sum(1 for s in searches if s["query_state"] == "not understood"),
                     "window_not_bounded": sum(1 for s in searches if "window not bounded" in s["state"]),
                     "empty_window": sum(1 for s in searches if s.get("_empty")),
                     "made_before_window": sum(1 for s in searches if s.get("_before")),
                     "no_status": sum(1 for s in searches if s.get("_no_status")),
                     "window_cut_at_search_time": sum(1 for s in searches if s.get("_cut")),
                     "window_before_retention": sum(1 for s in searches if s.get("_expired")),
                     "with_rejected_messages": sum(1 for s in searches if s.get("_rejected")),
                     "rejected_messages": sum(s.get("_rejected") or 0 for s in searches),
                     "request_mismatch": sum(1 for s in searches if s.get("_mismatch")),
                     "request_bodies_not_trusted": sum(1 for s in searches if s.get("_not_trusted")),
                     "request_mismatch_changes_coverage": sum(1 for s in searches if s.get("_mismatch_alone")),
                     "limit_not_understood": sum(1 for s in searches if s["kind"] != "error"
                                                 and s["limit_state"] == "not understood")},
        "search_rows": [{k: v for k, v in s.items() if not k.startswith("_")} for s in searches],
        "views": [{k: v for k, v in x.items() if not k.startswith("_")}
                  for _, x in sorted(views.items(), key=lambda kv: (kv[0] is None, kv[0] or ""))],
        "subusers_known": sorted(known),
        "subusers_from_snapshot": bool(cfg_ids),
        "subusers_from": [w for w, xs in (("searches", from_searches), ("message details", from_details),
                                          ("configuration snapshots", cfg_ids)) if xs],
        "subusers_listed": listed,
        "details": _details(con, ids),
        "inventory": _inventory(con, case, ids, views, known, names, a, searches, listed),
        "activity_match": _activity_match(con, case, cover, why_not, ids_logs),
        "requests": _requests(con, case, es, ids, window, top),
        "attribution": _attribution(con, case, ids_logs),
        "drop_events": sum(int(e.get("drop_events") or 0) for e in es),
        "pack_duplicates_removed": _pack_duplicates(con, case),
        "rejected": _rows(con, f"""SELECT kind, reason, count(*) AS records,
                                          min(evidence_id) AS first_evidence,
                                          arg_min(json_pointer, (evidence_id, response_index, json_pointer))
                                              AS first_pointer
                                   FROM sg_logs_reject WHERE evidence_id IN ({ids})
                                   GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2"""),
        "has_content": True,
    }
    for s in blk["search_rows"]:
        _fix([s], "date_utc", "window_lo_utc", "window_hi_utc")
        s["view"] = view_label(s.pop("subuser_id"), names)
    blk["headline_items"] = _headline(blk)
    blk["cannot_see"] = _cannot_see(blk)
    return blk


def _pack_duplicates(con, case) -> int:
    es = [e for e in entries(case) if "column_map" in e]
    if not es:
        return 0
    total = con.execute(f"SELECT count(*) FROM sg_logs_event WHERE evidence_id IN ({_ids(es)}) AND event <> 'received'"
                        ).fetchone()[0]
    kept = con.execute(f"SELECT count(*) FROM ({kept_events_sql(case)})").fetchone()[0]
    return total - kept


def _headline(b: dict) -> list[dict]:
    out = []

    def add(text, attention=True):
        out.append({"text": f"Email Logs: {text}", "attention": attention})
    s = b["searches"]
    if s["possibly_truncated"]:
        add(f"{s['possibly_truncated']:,} search(es) returned as many messages as their limit and are possibly "
            f"truncated (a search returns at most 1,000 messages and cannot be paged): search the halves of each such "
            f"window (§3).")
    if s["failed"] or b["details"]["failed"] or b["details"]["failed_request_not_recorded"]:
        n = s["failed"] + b["details"]["failed"] + b["details"]["failed_request_not_recorded"]
        add(f"{n:,} response(s) failed (an error body or an HTTP status of 300 or more): what they would have "
            f"returned is not in the case; repeat those requests (§3).")
    if s["window_not_recorded"]:
        add(f"{s['window_not_recorded']:,} search response(s) have no request body (NAME.request.json): what they "
            f"cover is not recorded, so their messages count only as a lower bound.")
    if s["query_not_understood"]:
        add(f"{s['query_not_understood']:,} search request bod(y/ies) could not be read (a query outside the "
            f"documented grammar, a subuser list that does not name one subuser, or a key other than query, limit "
            f"and subusers): what they cover is not known.")
    if s["limit_not_understood"]:
        add(f"{s['limit_not_understood']:,} search(es) have a limit that is not a whole number from 1 to 1,000: how "
            f"many messages they could return is not known, so they cover nothing (§3).")
    if s["total"] and not s["complete"]:
        add(f"None of the {s['total']:,} search response(s) is complete (§3 gives the state of each), so no time "
            f"counts as searched: every day's count of messages is a lower bound, and the searches are not compared "
            f"with the activity evidence (§10).")
    if s["request_mismatch"] or s["request_bodies_not_trusted"]:
        more = (f", and {s['request_bodies_not_trusted']:,} other search(es) of the same evidence file(s) have a "
                f"request body that is therefore not trusted to be theirs" if s["request_bodies_not_trusted"] else "")
        add(f"{s['request_mismatch']:,} search response(s) do not match the request recorded for them (messages "
            f"created outside the window or with a status outside the status set of their request body, or a request "
            f"line that is not a search's){more}: the files read with the responses describe other requests. These "
            f"searches do not count as complete, so the time only they cover counts as not searched and its days and "
            f"hours are lower bounds (§3 gives the reason for each).",
            attention=bool(s["request_mismatch_changes_coverage"]))
    if b["details"]["request_mismatch"]:
        add(f"{b['details']['request_mismatch']:,} message detail(s) do not match the request recorded for them (a "
            f"request line that is not a message detail's or names another message ID, or a search body in the "
            f"request-body file): the files read with the responses describe other requests, so the subuser such a "
            f"request line names is not known to be the detail's (§3).", attention=False)
    t = b["inventory"]["totals"]
    if t["without_created"]:
        add(f"{t['without_created']:,} of the {t['rows']:,} message(s) in the searches have no usable creation time "
            f"(absent, not readable or implausible): they count on no day and in no hour, and a day or hour that a "
            f"search returning one of them covers is a lower bound (§10).")
    if s["window_cut_at_search_time"]:
        add(f"{s['window_cut_at_search_time']:,} search(es) have a window that ends after the search was made (its "
            f"Date header, else the evidence's collection or intake time): a search returns no message created "
            f"after it, so each covers its window only up to then (§3).", attention=False)
    if s["window_before_retention"]:
        add(f"{s['window_before_retention']:,} search(es) have a window that holds time older than the "
            f"{RETENTION_DAYS}-day Email Logs retention at the time of the search (its Date header, else the "
            f"evidence's collection or intake time; the {RETENTION_DAYS} days are an excerpt of SendGrid's "
            f"documentation, not confirmed per plan): messages there can have expired, so that time counts as covered "
            f"by no search and its days are lower bounds (§3).")
    if s["with_rejected_messages"]:
        add(f"{s['rejected_messages']:,} message(s) returned by {s['with_rejected_messages']:,} search response(s) "
            f"were rejected at intake: they are in no count, and those searches do not count as complete, so the days "
            f"and hours only they cover are lower bounds and are left out of the comparison with the activity "
            f"evidence (§3).")
    if s["made_before_window"] or s["no_status"]:
        add(f"{s['made_before_window'] + s['no_status']:,} search(es) cover nothing: made before their window starts "
            f"({s['made_before_window']:,}), or with status conditions that leave no status ({s['no_status']:,}) "
            f"(§3).", attention=False)
    d = b["details"]
    if d["at_event_cap"]:
        add(f"{d['at_event_cap']:,} message detail(s) hold 100 events, the most a detail returns: their oldest events "
            f"(received and processed among them) can be missing"
            + (f"; {d['at_cap_without_received']:,} of them have no received event." if d["at_cap_without_received"]
               else "."), attention=False)
    m = b["activity_match"]
    if m["state"] == "compared":
        t = m["totals"]
        if t["in_email_logs_only"] and t["inventory_messages"]:
            share = 100.0 * t["in_email_logs_only"] / t["inventory_messages"]
            add(f"{t['in_email_logs_only']:,} of the {t['inventory_messages']:,} messages created in the time that both "
                f"the searches and the activity exports cover completely ({share:.1f}%) have no 'processed' record in "
                f"the activity evidence: the exports miss them, or their 'processed' event falls after the end of an "
                f"export's window (§10).")
        if t["in_activity_only"]:
            add(f"{t['in_activity_only']:,} message(s) with a 'processed' record in that time are in no Email Logs "
                f"search (retention, another subuser, or a processing delay at a window's start; §10).")
    elif m["state"] == "not comparable" and s["complete"] and b["inventory"]["activity_comparable"]:
        add(f"The Email Logs searches and the activity exports were not compared: {m['why']} (§10).", attention=False)
    if b["drop_events"]:
        add(f"{b['drop_events']:,} event(s) named 'drop' are read as 'dropped'.", attention=False)
    r = b["requests"]["totals"]
    if r["key_empty"] or r["key_absent"]:
        add(f"{r['key_empty'] + r['key_absent']:,} send request(s) carry no API key ID ({r['key_empty']:,} an empty "
            f"api_key_id, {r['key_absent']:,} none): the key is not recorded for them (§5).", attention=False)
    leads = b["requests"]["leads"]
    if leads["new_client_ips_total"]:
        add(f"{leads['new_client_ips_total']:,} client IP(s) first send with an API key inside the sending window "
            f"after that key was used before it (leads, §5).")
    n_ip, n_ua = leads["client_ips_placed_by_received_time_total"], leads["user_agents_placed_by_received_time_total"]
    n_key = leads["keys_placed_by_received_time_total"]
    if n_ip or n_ua or n_key:
        parts = ([f"new client IPs are not evaluable for {n_key:,} key(s) whose requests before the window are all "
                  f"placed that way"] if n_key else []) + (
            [f"new client IPs are not evaluable for {n_ip:,} client IP(s) of a key"] if n_ip else []) + (
            [f"user agents seen only inside the window are not evaluable for {n_ua:,} user agent(s)"] if n_ua else [])
        add(f"{leads['requests_placed_by_received_time_before_window']:,} send request(s) received before the sending "
            f"window have no 'processed' event of their messages in the evidence, so they are placed by their "
            f"received time and can lie inside the window: {', and '.join(parts)} (leads, §5).", attention=False)
    if leads["requests_without_key_in_window"]:
        add(f"New client IPs are not evaluable for {leads['requests_without_key_in_window']:,} send request(s) inside "
            f"the sending window from {leads['client_ips_without_key_in_window']:,} client IP(s): they carry no API "
            f"key ID (leads, §5).", attention=False)
    att = b["attribution"]
    if att.get("state") == "evaluated":
        n = sum(x["records"] for x in att["api_key_id"])
        if n:
            add(f"{n:,} activity record(s) without an api_key_id take the key from their Email Logs copy (§5).",
                attention=False)
    return out


def _cannot_see(b: dict) -> list[str]:
    out = [RETENTION_NOTE,
           "An Email Logs search cannot filter by API key or client IP and returns neither: only a message detail "
           "(one request per message) shows the key and the client IP of the send request.",
           "A message detail returns at most its 100 most recent events: for a message with more, the oldest "
           "(received and processed among them) are missing.",
           "API calls other than sends (for example a key tested with GET /v3/scopes, or settings changed) appear in "
           "no Email Logs response."]
    if b["details"]["details"] and b["details"]["without_received"]:
        out.append(f"Email Logs: {b['details']['without_received']:,} message detail(s) have no received event, so "
                   f"their send request's client IP, user agent and protocol are not in the case.")
    return out
