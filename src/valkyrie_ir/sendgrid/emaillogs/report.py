"""The Email Logs block in the full and the shareable report, its CSV tables and its restricted file.

Full report: §3 (the responses and what they cover), §4 (send requests per hour), §5 (send requests by client IP,
API key, user agent and protocol; leads; attribution of activity records), §10 (the message inventory per day and
its comparison with the activity records) and the method section. Search queries are never shown (a query can name
a recipient), nor the subjects, From addresses or recipients of search messages. Strings from the evidence are
escaped and shortened.

Shareable report: counts and indicators only. Client IPs (values that are not IP addresses counted in one row),
user agents of the sending clients and protocols with their request counts, the searches' states, and the messages
per day for the parent account and for the subusers together. Never API key IDs, message or record IDs, subjects,
From addresses, subuser IDs or names, teammate usernames or queries.
"""

import re

from valkyrie_ir.sendgrid.emaillogs.analysis import RETENTION_DAYS, SOURCES_SQL
from valkyrie_ir.sendgrid.report import _table, clean, code, num, write_csv, write_query

JSON_ROWS = 1000          # rows of each list in the JSON report (the CSV tables hold every row)
UA_SHOWN = 120
NOT_IP_ROW = "values that are not IP addresses ({:,})"
NOT_RECORDED = "(not recorded)"
OTHER_PROTOCOLS = "other values"
EVERY_STATUS, NO_STATUS = "(every status)", "(no status)"
_PROTOCOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9/._+-]{0,19}")
SHAREABLE_HOLDS = [
    "Email Logs: the state of the searches and of the message details, the messages per day for the parent account "
    "and for the subusers together, and the send requests by client IP (values that are not IP addresses are counted "
    "in one row, never shown), by the sending client's user agent and by protocol",
]
SHAREABLE_LEAVES_OUT = [
    "Email Logs search queries, the subjects, From addresses and recipients of search messages, subuser IDs, and "
    "error messages of failed responses",
]


def _md(s, limit: int = 120) -> str:
    """Evidence text in a Markdown table cell or sentence: control characters replaced, cut, table and code marks
    escaped."""
    return clean(s, limit).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("[", "\\[") \
        .replace("*", "\\*").replace("<", "&lt;")


def _n(v) -> str:
    return "n/a" if v is None else num(v)


def _window(s: dict) -> str:
    if s.get("query_state") == "not recorded":
        return "not recorded"
    if s.get("query_state") == "not understood":
        return "not understood"
    lo, hi = s.get("window_lo_utc"), s.get("window_hi_utc")
    if not lo and not hi:
        return "not bounded"
    a = (lo + ("" if s.get("window_lo_incl") else " (excluded)")) if lo else "no lower bound"
    b = (hi + (" (included)" if s.get("window_hi_incl") else "")) if hi else "no upper bound"
    return f"{a} to {b}"


def _statuses(s: dict) -> str:
    if s.get("query_state") != "read":
        return ""
    st = s.get("statuses")
    if st is None:
        return EVERY_STATUS
    return ", ".join(st) if st else NO_STATUS


def _limit(s: dict) -> str:
    if s.get("limit_state") is None or s.get("query_state") == "not recorded":
        return "not recorded" if s.get("kind") != "error" or s.get("query_state") else ""
    if s["limit_state"] == "not understood":
        return "not understood"
    if s["limit_state"] == "default":
        return f"{s['limit_value']:,} (default)"
    return f"{s['limit_value']:,}"


def render(block: dict, top: int, where: str) -> list[str]:
    if where == "coverage":
        return _coverage(block, top)
    if where == "timeline":
        return _timeline(block, top)
    if where == "sources":
        return _sources(block, top)
    if where == "reconciliation":
        return _reconciliation(block, top)
    if where == "method":
        return METHOD
    return []


def _coverage(b: dict, top: int) -> list[str]:
    s, d = b["searches"], b["details"]
    L = ["### Email Logs responses", ""]
    L.append(f"Evidence {', '.join(map(str, b['evidence']))}: {s['total']:,} search response(s) ({s['complete']:,} "
             f"complete, {s['possibly_truncated']:,} possibly truncated, {s['failed']:,} failed, "
             f"{s['window_not_recorded']:,} without a request body, {s['query_not_understood']:,} with a request "
             f"body that was not understood, {s['request_mismatch']:,} that do not match the request recorded for "
             f"them and {s['request_bodies_not_trusted']:,} other(s) in a file whose request bodies do not line up "
             f"with its responses, {s['window_not_bounded']:,} without both window bounds, {s['empty_window']:,} with "
             f"an empty window, {s['made_before_window']:,} made before their window starts, {s['no_status']:,} "
             f"whose status conditions leave no status, {s['limit_not_understood']:,} with a limit that was not "
             f"understood, {s['with_rejected_messages']:,} with messages rejected at intake; "
             f"{s['window_cut_at_search_time']:,} whose window ends after the search was made, "
             f"{s['window_before_retention']:,} whose window holds time older than the retention at the time of the "
             f"search); {d['details']:,} message "
             f"detail(s) of {d['messages']:,} message(s) ({d['repeated']:,} repeated), {d['at_event_cap']:,} at the "
             f"100-event cap, {d['without_received']:,} without a received event, {d['without_processed']:,} without "
             f"a processed event, {d['failed'] + d['failed_request_not_recorded']:,} failed, "
             f"{d['request_mismatch']:,} that do not match the request recorded for them. A search is complete "
             f"when its request body is recorded and has no key other than query, limit and subusers, "
             f"its query was read, the request recorded for it is its own (its request line is a search's, each "
             f"message it returned was created inside the window of its request body and has a status of its status "
             f"set, and no other response of its file shows that the file's request bodies do not line up), it has "
             f"both window bounds with the lower before the upper and was made after the "
             f"lower, its status conditions leave a status, its limit was understood, it returned fewer messages "
             f"than its limit, and intake stored every message it returned; a search that returned as many as its "
             f"limit (or 1,000, the most a response holds, for a larger limit) is possibly truncated (Email Logs has "
             f"no paging). A search returns no message created after it was made, so its window ends at the latest "
             f"then: at its response's Date header, else at the evidence's collection time (--collected-utc), else at "
             f"its intake time. Email Logs keeps {RETENTION_DAYS} days of messages (an excerpt of SendGrid's "
             f"documentation, not confirmed per plan), so the part of a window more than {RETENTION_DAYS} days before "
             f"that time counts as covered by no search: messages there can have expired.")
    L.append("")
    rows = b["search_rows"]
    if rows:
        shown = rows[:max(top, 25)]
        L.append(f"Search responses, in file order. Showing {len(shown):,} of {len(rows):,}; all are in "
                 f"`email_logs_searches.csv`. Queries are not shown.")
        L.append("")
        L += _table(["Evidence", "Response", "View", "Window (UTC)", "Statuses", "Other conditions", "Limit",
                     "Messages", "State"],
                    [[r["evidence_id"], r["response_index"], _md(r["view"], 80), _window(r), _md(_statuses(r), 80),
                      _n(r["other_filters"]) if r.get("query_state") == "read" else "", _limit(r),
                      _n(r["messages"]) if r["kind"] != "error" else "",
                      _md(r["state"], 400) + (f" ({code(r['error_message'], 200)})" if r.get("error_message") else "")]
                     for r in shown])
        L.append("")
    if b["views"]:
        L.append("What the complete searches over every status and without other conditions cover, per view. "
                 "Searches of different subusers are separate views: a search of the parent account does not return "
                 "a subuser's messages, and nothing is added up across views.")
        L.append("")
        vrows = []
        for v in b["views"]:
            ws = v["windows"]
            cover = (f"{ws[0]['from_utc']} to {ws[-1]['to_utc']}" + (f" in {len(ws):,} windows" if len(ws) > 1 else "")
                     if ws else "nothing")
            gaps = "; ".join(v["gaps"][:3]) + (f"; and {len(v['gaps']) - 3:,} more" if len(v["gaps"]) > 3 else "")
            vrows.append([_md(v["label"], 80), num(v["searches"]), num(v["complete"]), cover,
                          _n(v["covered_hours"]), gaps or "none", num(len(v["filtered_views"])), num(v["other"])])
        L += _table(["View", "Searches", "Complete", "Covered (UTC)", "Hours", "Gaps between windows",
                     "Filtered searches (status sets or conditions)", "Other searches"], vrows)
        L.append("")
    if b["subusers_known"]:
        xs = b["subusers_from"]
        src = (", ".join(xs[:-1]) + " and " + xs[-1]) if len(xs) > 1 else xs[0]
        L.append(f"Subusers known from the {src}: {', '.join(code(x, 20) for x in b['subusers_known'][:20])}"
                 + (f" and {len(b['subusers_known']) - 20:,} more" if len(b["subusers_known"]) > 20 else "") + ".")
        L.append("")
    if b["searches"]["total"] and not b.get("subusers_listed"):
        L.append("No configuration snapshot of the parent account lists the subusers completely (`/v3/subusers`): "
                 "the account's subuser set is not known, so no day's count of messages in the searches is exact.")
        L.append("")
    if b["rejected"]:
        L.append("Records that could not be stored (`sg_logs_reject` in the store holds each with its JSON pointer; "
                 "`#3/messages/17` is the 18th message of the third response of the file):")
        L.append("")
        L += _table(["Record", "Reason", "Records", "First (evidence, pointer)"],
                    [[x["kind"], clean(x["reason"], 120), num(x["records"]),
                      f"{x['first_evidence']}, {code(x['first_pointer'], 60)}"] for x in b["rejected"][:top]])
        if len(b["rejected"]) > top:
            L.append(f"Showing {top:,} of {len(b['rejected']):,} reasons; the JSON report lists all.")
        L.append("")
    if b["pack_duplicates_removed"]:
        L.append(f"{b['pack_duplicates_removed']:,} detail event(s) repeat an event of another detail of the same "
                 f"message (the message pulled again) and are counted once.")
        L.append("")
    return L


def _timeline(b: dict, top: int) -> list[str]:
    hours = b["requests"]["hours"]
    if not hours:
        return []
    L = ["### Send requests per hour (Email Logs)", ""]
    shown = hours[:max(top, 48)]
    L.append(f"Send requests by the hour they were received (the `received` event's time). Recipients are a lower "
             f"bound in an hour with requests that record no recipient count. Showing {len(shown):,} of "
             f"{len(hours):,}; all are in `email_logs_request_hours.csv`.")
    L.append("")
    L += _table(["Hour (UTC)", "Requests", "Recipients", "Client IPs"],
                [[h["hour"], num(h["requests"]),
                  ("≥ " if h["requests_without_count"] and h["recipients"] is not None else "") + _n(h["recipients"]),
                  num(h["client_ips"])] for h in shown])
    L.append("")
    return L


def _more(shown: int, total: int, csv_name: str) -> str:
    return (f"Showing {shown:,} of {total:,}; all are in `{csv_name}`." if total > shown
            else f"All {total:,} are shown (also in `{csv_name}`).")


def _lead_table(L: list, title: str, rows: list[dict], total: int, top: int, cols: list[tuple]) -> None:
    if not total:
        return
    shown = rows[:top]
    L.append(f"{title} {_more(len(shown), total, 'email_logs_leads.csv')}")
    L.append("")
    L += _table([h for h, _ in cols], [[f(r) for _, f in cols] for r in shown])
    L.append("")


def _sources(b: dict, top: int) -> list[str]:
    rq = b["requests"]
    t = rq["totals"]
    L = ["### Send requests (Email Logs `received` events)", ""]
    if not t["requests"]:
        why = ("no message detail in the evidence holds a received event" if b["details"]["details"]
               else "the evidence holds no message detail")
        L += [f"No send request is in the evidence: {why}. A search returns neither the API key nor the client IP of "
              f"a send request.", ""]
        return L + _attribution(b, top)
    L.append(f"{t['requests']:,} send request(s), counted once per request ID (recv_msgid), from "
             f"{t['received_records']:,} received record(s) ({t['repeated']:,} request(s) seen more than once, "
             f"{t['copies_differ']:,} whose copies hold different values; {t['from_activity_records']:,} with a copy "
             f"among the activity records), {t['first_utc'] or 'no usable time'} to {t['last_utc'] or 'no usable time'}"
             f". {t['client_ips']:,} client IP(s) and {t['api_keys']:,} API key ID(s). Recipients: "
             + (f"{t['recipients']:,} in the {t['with_recipient_count']:,} request(s) that record a count"
                if t["recipients"] is not None else "n/a (no request records a count)")
             + f". {t['key_empty']:,} request(s) carry an empty api_key_id and {t['key_absent']:,} none; "
             f"{t['without_user_agent']:,} carry no user agent; {t['without_time']:,} have no usable time. Protocols: "
             + ", ".join(f"{code(p['protocol'], 30)} {p['requests']:,}" for p in rq["protocols"]) + ".")
    L.append("")
    src = rq["sources"]
    L.append(f"Send requests by client IP, API key ID, user agent and protocol (the user agent is the sending "
             f"client's; e-mail-like text in it is shown as `<email>`). "
             f"{_more(len(src['top'][:top]), src['total'], 'email_logs_request_sources.csv')}")
    L.append("")
    L += _table(["Client IP", "Class", "API key ID", "User agent", "Protocol", "Requests", "Recipients",
                 "First (UTC)", "Last (UTC)"],
                [[code(x["client_ip"], 60) if x["client_ip"] is not None else "n/a", clean(x["ip_class"], 40),
                  code(x["api_key_id"], 60) if x["api_key_id"] is not None else "n/a",
                  code(x["useragent"], UA_SHOWN) if x["useragent"] is not None else "n/a",
                  code(x["protocol"], 30) if x["protocol"] is not None else "n/a", num(x["requests"]),
                  ("≥ " if x["requests_without_recipient_count"] and x["recipients"] is not None else "")
                  + _n(x["recipients"]), x["first_utc"] or "", x["last_utc"] or ""] for x in src["top"][:top]])
    L.append("")
    ld = rq["leads"]
    L.append("#### Leads from the send requests (not verdicts)")
    L.append("")
    if ld["window"] is None:
        L += [f"The sending window is {ld['window_state']}, so no lead is evaluated.", ""]
    else:
        w = ld["window"]
        L.append(f"The sending window is {w['from_utc']} to {w['to_utc']} (the first to the last 'processed' event of "
                 f"{clean(w['basis'], 200)}). A request is placed in time by the first 'processed' event of its "
                 f"messages in the evidence, else by its received time: {ld['requests_placed_by_received_time']:,} "
                 f"request(s) are placed by their received time "
                 f"({_n(ld['requests_placed_by_received_time_before_window'])} of them before the window, where they "
                 f"can lie inside it), and {ld['requests_not_placed']:,} have no usable time and are not placed. Each "
                 f"list shows at most {min(top, ld['shown_at_most']):,} rows; `email_logs_leads.csv` holds every "
                 f"lead.")
        L.append("")
        ip = lambda r: code(r["client_ip"], 60)          # noqa: E731
        key = lambda r: code(r["api_key_id"], 60)        # noqa: E731
        ua = lambda r: code(r["useragent"], UA_SHOWN)    # noqa: E731
        common = [("Requests", lambda r: num(r["requests"])), ("Recipients", lambda r: _n(r["recipients"])),
                  ("First (UTC)", lambda r: r["first_utc"] or ""), ("Last (UTC)", lambda r: r["last_utc"] or "")]
        _lead_table(L, "Client IPs that first send with an API key inside the sending window, after that key was "
                       "used before it.", ld["new_client_ips"], ld["new_client_ips_total"], top,
                    [("API key ID", key), ("Client IP", ip)] + common
                    + [("Requests with the key before the window", lambda r: num(r["requests_with_key_before_window"]))])
        _lead_table(L, "API keys without a request before the window: whether a client IP is new for them is not "
                       "evaluable.", ld["keys_not_evaluable"], ld["keys_not_evaluable_total"], top,
                    [("API key ID", key)] + common)
        _lead_table(L, "API keys whose requests before the window are all placed by their received time, so that "
                       "they can lie inside it: whether a client IP is new for them is not evaluable.",
                    ld["keys_placed_by_received_time"], ld["keys_placed_by_received_time_total"], top,
                    [("API key ID", key)] + common)
        _lead_table(L, "Client IPs of a key whose requests before the window are all placed by their received time: "
                       "not evaluable.", ld["client_ips_placed_by_received_time"],
                    ld["client_ips_placed_by_received_time_total"], top, [("API key ID", key), ("Client IP", ip)] + common)
        if ld["requests_without_key_in_window"]:
            L.append(f"{ld['requests_without_key_in_window']:,} request(s) inside the window carry no API key ID, from "
                     f"{ld['client_ips_without_key_in_window']:,} client IP(s): whether those client IPs are new for "
                     f"a key is not evaluable.")
            L.append("")
            _lead_table(L, "Client IPs of the requests without an API key ID inside the window.",
                        ld["client_ips_without_key"], ld["client_ips_without_key_total"], top,
                        [("Client IP", ip)] + common)
        if ld["user_agents_state"] != "evaluated":
            L += [f"User agents seen only inside the window: {clean(ld['user_agents_state'], 300)}.", ""]
        else:
            if not ld["user_agents_only_in_window_total"]:
                L += ["No user agent is seen only inside the window.", ""]
            _lead_table(L, "User agents seen only inside the sending window.", ld["user_agents_only_in_window"],
                        ld["user_agents_only_in_window_total"], top, [("User agent", ua)] + common)
            _lead_table(L, "User agents whose requests before the window are all placed by their received time: not "
                           "evaluable.", ld["user_agents_placed_by_received_time"],
                        ld["user_agents_placed_by_received_time_total"], top, [("User agent", ua)] + common)
        if not (ld["new_client_ips_total"] or ld["keys_not_evaluable_total"]
                or ld["client_ips_placed_by_received_time_total"] or ld["keys_placed_by_received_time_total"]):
            L += ["No client IP is new for a key inside the window, and none is not evaluable.", ""]
    return L + _attribution(b, top)


def _attribution(b: dict, top: int) -> list[str]:
    att = b["attribution"]
    L = ["#### Activity records that take a value from their Email Logs copy", ""]
    if att.get("state") != "evaluated":
        return L + [f"Not evaluable: {clean(att.get('why'), 300)}.", ""]
    for field, label in (("api_key_id", "API key ID"), ("originating_ip", "client IP (originating_ip)")):
        rows = att[field]
        if not rows:
            L += [f"No analyzed record takes its {label} from an Email Logs copy.", ""]
            continue
        n = sum(x["records"] for x in rows)
        shown = rows[:top]
        L.append(f"{n:,} analyzed record(s) whose activity copies hold no {label} take it from their Email Logs "
                 f"copy. Showing {len(shown):,} of {len(rows):,} value(s)"
                 + (f"; {len(rows) - len(shown):,} more are in `email_logs_attribution.csv`." if len(rows) > len(shown)
                    else " (also in `email_logs_attribution.csv`)."))
        L.append("")
        L += _table([label[0].upper() + label[1:], "Records", "Processed"],
                    [[code(x["value"], 60), num(x["records"]), num(x["processed"])] for x in shown])
        L.append("")
    return L


def _reconciliation(b: dict, top: int) -> list[str]:
    inv = b["inventory"]
    t = inv["totals"]
    L = ["### Email Logs inventory", ""]
    if not t["rows"] and not inv["days"]:
        L += ["No search message is in the evidence.", ""]
        return L
    listed = ("" if inv.get("subusers_listed") else
              " No configuration snapshot of the parent account lists the subusers completely (`/v3/subusers`), so "
              "the account's subuser set is not known and every day's count is a lower bound.")
    L.append(f"{t['messages']:,} distinct message(s) in the searches, counted once however many responses return "
             f"them ({t['seen_more_than_once']:,} returned more than once). A message's status is the one in the "
             f"response with the latest Date header; {t['status_differs']:,} message(s) have different statuses in "
             f"different responses. {t['without_created']:,} have no usable creation time"
             + (", so a day or hour that a search returning one of them covers is a lower bound" if t["without_created"]
                else "")
             + f". A day's count is exact only when complete "
             f"searches of every known view ({', '.join(_md(v, 80) for v in inv['views_compared'])}) cover the whole "
             f"day and the account's subusers are known; otherwise it is a lower bound.{listed} A day without a "
             f"search message is listed when a complete search covers part of it, or a search's window holds it "
             f"where it is older than the retention or the search has rejected messages, and SendGrid's statistics "
             f"or the activity evidence give a figure for it. The parent account's or the subusers' figure is n/a "
             f"for a day none of their complete searches covers any of.")
    L.append("")
    days = inv["days"]
    shown = days[:max(top, 31)]
    L.append(f"Messages per UTC day of creation (sg_message_id_created_at), next to SendGrid's daily statistics and "
             f"the activity evidence's processed messages (by the day of the 'processed' event). The activity figure "
             f"is exact only for a day the activity exports cover completely; for a day they cover in part it is a "
             f"lower bound, with the minutes they cover completely, and for a day they cover none of and hold no "
             f"processed record on it is n/a. Showing {len(shown):,} of {len(days):,} (all in `email_logs_days.csv`); "
             f"per hour, view and status in `email_logs_inventory.csv`.")
    L.append("")
    L += _table(["Day", "Messages in searches", "Parent account", "Subusers", "Count is", "Stats processed",
                 "Activity processed messages"],
                [[d["day"], num(d["messages"]), _n(d["parent"]), _n(d["subusers"]),
                  d["messages_are"] + (f" ({_md(d['why'], 160)})" if d["why"] else ""), _n(d["stats_processed"]),
                  _activity_cell(d)] for d in shown])
    L.append("")
    m = b["activity_match"]
    if m["state"] != "compared":
        L += [f"Messages in the searches and in the activity evidence: {m['state']} ({clean(m['why'], 400)}).", ""]
        return L
    x = m["totals"]
    L.append(f"In the {m['covered_hours']:,} hour(s) that both every known view's searches and the activity exports "
             f"cover completely ({m['windows'][0]['from_utc']} to {m['windows'][-1]['to_utc']}, "
             f"{len(m['windows']):,} window(s), of the {m['searched_hours']:,} hour(s) the searches cover): "
             f"{x['inventory_messages']:,} message(s) in the searches, {x['with_processed_record']:,} with a "
             f"'processed' record in the activity evidence and {x['in_email_logs_only']:,} without one (in Email Logs, "
             f"not in the activity evidence); {x['in_activity_only']:,} message(s) whose 'processed' record lies in "
             f"that time are in no search (in the activity evidence, not in Email Logs: retention, another subuser, "
             f"or a send processed after the window it was created in). Per hour in `email_logs_activity_match.csv`.")
    L.append("")
    return L


def _minutes(m) -> str:
    return f"{m:,.0f}" if float(m).is_integer() else f"{m:,.1f}"


def _activity_cell(d: dict) -> str:
    v = d.get("activity_processed_messages")
    if v is None:
        return "n/a" if d.get("activity_covered_minutes") is None else "n/a (no export covers the day)"
    if d.get("activity_processed_are") == "exact":
        return num(v)
    return f"≥ {num(v)} ({_minutes(d['activity_covered_minutes'])} of 1,440 minutes covered completely)"


METHOD = [
    "- Email Logs: a search's window is read from its request body: the `sg_message_id_created_at` bounds of its "
    "query, each included or excluded as written (a bound without a zone is read as UTC), with its status set "
    "(`status IN (...)`) and the number of its other conditions. A search returns no message created after it was "
    "made, so its window ends at the latest then: at its response's Date header, else at the evidence's collection "
    f"time, else at its intake time. Email Logs keeps {RETENTION_DAYS} days of messages (an excerpt of SendGrid's "
    f"documentation, not confirmed per plan), so a window starts at the earliest {RETENTION_DAYS} days before that "
    "time; a window wholly older than that covers nothing. A search without a recorded body, with a query outside the "
    "documented grammar or a key other than `query`, `limit` and `subusers`, "
    "without both bounds, made before its window starts or with status conditions that leave no status covers "
    "nothing. So does a search that does not match the request recorded for it: the files read with a response file "
    "are matched to its responses by position, so a search whose request line is not a search's, or that returned a "
    "message created outside the window of its request body or with a status outside its status set, is read with "
    "another request's files; the request bodies of its file then do not line up with the responses, and no search "
    "of that file with a body counts as complete. A search that returned as many messages as its limit is possibly "
    "truncated, and one with messages that "
    "intake rejected does not cover its window completely. Only complete searches over "
    "every status without other conditions count as covering a view's time, and the parent account and each subuser "
    "are separate views.",
    "- Email Logs: the searches are compared with the activity records only inside the time that every known view's "
    "complete searches and the activity exports both cover completely (an export's covered time as in §3); outside "
    "it, a message without a 'processed' record shows nothing about the exports.",
    "- Email Logs: a message returned by several responses is counted once, with the status of the response with the "
    "latest Date header (then the latest evidence and response). Nothing is added up across responses.",
    "- Email Logs: `received` events are send requests, not messages: they are counted once per request ID "
    "(recv_msgid) and never join the activity records. A request takes the API key ID and the client IP of its "
    "message detail when its received event holds none, and each field from the copy that fills it when its copies "
    "do not. The other events of a message detail join the activity records, "
    "with the detail's API key ID, client IP, From, subject and template; an event repeated in another detail "
    "of the same message is kept once (the copy in the file with the lowest SHA-256).",
    "- Email Logs: the leads place a send request in the sending window by the first 'processed' event of its "
    "messages in the evidence, or by its received time when the evidence holds none of them. A request placed by its "
    "received time before the window can lie inside it, so it does not count as a use of its key before the window: "
    "a key whose requests before the window are all placed that way is not evaluable, nor is a client IP of a key "
    "whose requests before the window are all placed that way, nor such a user agent that has no request after the "
    "window.",
]


# ----- tables ------------------------------------------------------------------------------------------------------

def _search_table(b: dict) -> list[dict]:
    """email_logs_searches.csv: one row per search response, without its query."""
    out = []
    for r in b["search_rows"]:
        out.append({"evidence_id": r["evidence_id"], "response": r["response_index"], "view": r["view"],
                    "kind": r["kind"], "http_status": r["http_status"], "date_utc": r["date_utc"],
                    "window_from_utc": r["window_lo_utc"], "from_included": r["window_lo_incl"],
                    "window_to_utc": r["window_hi_utc"], "to_included": r["window_hi_incl"],
                    "query_state": r["query_state"], "statuses": _statuses(r), "other_conditions": r["other_filters"],
                    "limit": r["limit_value"], "limit_state": r["limit_state"], "messages": r["messages"],
                    "full_page": r["full_page"], "messages_rejected": r["records_rejected"],
                    "complete": r["complete"], "state": r["state"], "error_message": r["error_message"]})
    return out


def write_tables(case, con, b: dict, res) -> list:
    outs = [write_csv(case, res / "email_logs_searches.csv", _search_table(b)),
            write_csv(case, res / "email_logs_inventory.csv", b["inventory"]["hours"]),
            write_csv(case, res / "email_logs_days.csv", b["inventory"]["days"])]
    if b["activity_match"]["state"] == "compared":
        outs.append(write_csv(case, res / "email_logs_activity_match.csv", b["activity_match"]["hours"]))
    ts = lambda c: f"strftime({c}, '%Y-%m-%dT%H:%M:%SZ') AS {c}"   # noqa: E731
    outs.append(write_query(case, con, res / "email_logs_requests.csv", f"""
        SELECT recv_msgid AS request_id, {ts('ts_utc')}, {ts('place_utc')}, placed_by, client_ip_shown AS client_ip,
               api_key_id, useragent_shown AS useragent, protocol, api_version, recipient_count, size, copies, details,
               messages_seen, copies_differ, array_to_string(sources, ', ') AS sources, evidence_id, record_id
        FROM vk_logs_req ORDER BY ts_utc NULLS LAST, req_key"""))
    outs.append(write_query(case, con, res / "email_logs_request_sources.csv", f"""
        SELECT * REPLACE (strftime(first_utc, '%Y-%m-%dT%H:%M:%SZ') AS first_utc,
                          strftime(last_utc, '%Y-%m-%dT%H:%M:%SZ') AS last_utc) FROM ({SOURCES_SQL})"""))
    outs.append(write_csv(case, res / "email_logs_request_hours.csv", b["requests"]["hours"]))
    outs.append(write_query(case, con, res / "email_logs_leads.csv", f"""
        SELECT lead, api_key_id, client_ip, useragent, {ts('first_utc')}, {ts('last_utc')}, requests, recipients,
               requests_with_key_before_window
        FROM vk_logs_leads
        ORDER BY lead, requests DESC, first_utc NULLS LAST, api_key_id NULLS LAST, client_ip NULLS LAST,
                 useragent NULLS LAST"""))
    att = b["attribution"]
    if att.get("state") == "evaluated":
        outs.append(write_csv(case, res / "email_logs_attribution.csv",
                              [{"field": f, **x} for f in ("api_key_id", "originating_ip") for x in att[f]]
                              or [{"field": None, "value": None, "records": None, "processed": None}][:0]))
    return outs


def _capped(rows: list, key: str, out: dict) -> None:
    out[key] = rows[:JSON_ROWS]
    out[key + "_total"] = len(rows)


def strip_for_json(b: dict) -> dict:
    """The block as the JSON report holds it: every list capped at JSON_ROWS rows, with its total next to it (the
    CSV tables hold every row)."""
    js = dict(b)
    _capped(b["search_rows"], "search_rows", js)
    inv = dict(b["inventory"])
    _capped(b["inventory"]["hours"], "hours", inv)
    _capped(b["inventory"]["days"], "days", inv)
    js["inventory"] = inv
    m = dict(b["activity_match"])
    _capped(m.get("hours") or [], "hours", m)
    js["activity_match"] = m
    rq = dict(b["requests"])
    _capped(b["requests"]["hours"], "hours", rq)
    js["requests"] = rq
    att = dict(b["attribution"])
    for f in ("api_key_id", "originating_ip"):
        if f in att:
            _capped(b["attribution"][f], f, att)
    js["attribution"] = att
    return js


# ----- shareable ---------------------------------------------------------------------------------------------------

def _rows(con, sql: str) -> list[dict]:
    cur = con.execute(sql)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _shareable_sources_sql() -> str:
    """Send requests by client IP, user agent and protocol, without API key IDs: a client IP value that is not an IP
    address is not shown (ip NULL, class 'not an IP address'), an empty or absent one is 'not recorded'; a protocol
    that is not a short plain token is counted under OTHER_PROTOCOLS."""
    return f"""
        SELECT CASE WHEN c.ip_class IS NOT NULL AND c.ip_class <> 'not an IP address' THEN q.client_ip END AS ip,
               CASE WHEN coalesce(q.client_ip, '') = '' THEN 'not recorded' ELSE c.ip_class END AS ip_class,
               q.useragent_shown AS useragent,
               CASE WHEN q.protocol IS NULL THEN NULL
                    WHEN regexp_full_match(q.protocol, '{_PROTOCOL.pattern}') THEN q.protocol
                    ELSE '{OTHER_PROTOCOLS}' END AS protocol,
               count(*) AS requests, sum(q.recipient_count) AS recipients,
               count(*) FILTER (WHERE q.recipient_count IS NULL) AS requests_without_recipient_count,
               min(q.ts_utc) AS first_utc, max(q.ts_utc) AS last_utc
        FROM vk_logs_req q LEFT JOIN vk_logs_ipclass c ON c.ip = q.client_ip AND q.client_ip <> ''
        GROUP BY 1, 2, 3, 4"""


def _protocols_shown(protocols: list[dict]) -> list[dict]:
    out: dict[str, int] = {}
    for p in protocols:
        name = p["protocol"]
        if name != "(not in this source)" and not _PROTOCOL.fullmatch(name or ""):
            name = OTHER_PROTOCOLS
        out[name] = out.get(name, 0) + p["requests"]
    return [{"protocol": k, "requests": v} for k, v in sorted(out.items(), key=lambda kv: (-kv[1], kv[0]))]


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt is not None else None


def shareable(con, a: dict, b: dict, top: int) -> dict | None:
    s, d, r = b["searches"], b["details"], b["requests"]["totals"]
    not_ip = con.execute("""SELECT count(DISTINCT q.client_ip) FROM vk_logs_req q JOIN vk_logs_ipclass c
                                 ON c.ip = q.client_ip
                             WHERE q.client_ip <> '' AND c.ip_class = 'not an IP address'""").fetchone()[0]
    ips = _rows(con, f"""SELECT ip, ip_class, sum(requests) AS requests, sum(recipients) AS recipients,
                                sum(requests_without_recipient_count) AS requests_without_recipient_count,
                                min(first_utc) AS first_utc, max(last_utc) AS last_utc
                         FROM ({_shareable_sources_sql()}) GROUP BY 1, 2
                         ORDER BY requests DESC, ip NULLS LAST, ip_class LIMIT {int(max(top, 1))}""")
    ip_rows = con.execute(f"SELECT count(*) FROM (SELECT DISTINCT ip, ip_class FROM ({_shareable_sources_sql()}))"
                          ).fetchone()[0]
    for x in ips:
        x["first_utc"], x["last_utc"] = _iso(x["first_utc"]), _iso(x["last_utc"])
        if x["ip"] is None:
            x["ip"] = NOT_IP_ROW.format(not_ip) if x["ip_class"] == "not an IP address" else NOT_RECORDED
    uas = _rows(con, f"""SELECT useragent, sum(requests) AS requests FROM ({_shareable_sources_sql()})
                         GROUP BY 1 ORDER BY 2 DESC, 1 NULLS LAST LIMIT {int(max(top, 1))}""")
    ua_total = con.execute(f"SELECT count(DISTINCT coalesce(useragent, chr(0))) FROM ({_shareable_sources_sql()})"
                           ).fetchone()[0]
    for x in uas:
        x["useragent"] = NOT_RECORDED if x["useragent"] in (None, "") else clean(x["useragent"], UA_SHOWN)
    days = [{k: x[k] for k in ("day", "messages", "parent", "subusers", "messages_are")} for x in b["inventory"]["days"]]
    m = b["activity_match"]
    sb = {
        "searches": {k: s[k] for k in ("total", "complete", "possibly_truncated", "failed", "window_not_recorded",
                                        "query_not_understood", "window_not_bounded", "empty_window",
                                        "made_before_window", "no_status", "limit_not_understood",
                                        "window_cut_at_search_time", "window_before_retention",
                                        "with_rejected_messages", "rejected_messages", "request_mismatch",
                                        "request_bodies_not_trusted")},
        "details": {k: d[k] for k in ("details", "messages", "at_event_cap", "without_received", "failed",
                                       "failed_request_not_recorded", "request_mismatch")},
        "messages_per_day": days,
        "requests": {k: r[k] for k in ("requests", "recipients", "with_recipient_count", "client_ips", "api_keys",
                                        "key_empty", "key_absent", "first_utc", "last_utc")},
        "protocols": _protocols_shown(b["requests"]["protocols"]),
        # rows: one per client IP, one for the values that are not IP addresses, one for requests without one
        "client_ips": {"total": ip_rows, "top": ips, "not_ip_values": not_ip},
        "user_agents": uas,
        "user_agents_total": ua_total,
        "activity_match": ({"state": m["state"], "totals": m["totals"]} if m["state"] == "compared"
                           else {"state": m["state"]}),
    }
    sb["read_first"] = _read_first(sb)
    return sb


def _read_first(sb: dict) -> list[str]:
    s, r = sb["searches"], sb["requests"]
    out = [f"Email Logs: {s['total']:,} search response(s) ({s['complete']:,} complete, {s['possibly_truncated']:,} "
           f"possibly truncated, {s['failed']:,} failed), {sb['details']['details']:,} message detail(s) and "
           f"{r['requests']:,} send request(s)."]
    if s["total"] and not s["complete"]:
        out.append("Email Logs: no search response is complete, so every day's count of messages is a lower bound.")
    if s["made_before_window"] or s["no_status"]:
        out.append(f"Email Logs: {s['made_before_window'] + s['no_status']:,} search(es) cover nothing: made before "
                   f"their window starts ({s['made_before_window']:,}), or with status conditions that leave no status "
                   f"({s['no_status']:,}).")
    if s["window_cut_at_search_time"]:
        out.append(f"Email Logs: {s['window_cut_at_search_time']:,} search(es) have a window that ends after the "
                   f"search was made: each covers its window only up to then.")
    if s["window_before_retention"]:
        out.append(f"Email Logs: {s['window_before_retention']:,} search(es) have a window that holds time older than "
                   f"the {RETENTION_DAYS}-day retention at the time of the search (an excerpt of SendGrid's "
                   f"documentation, not confirmed per plan): that time counts as covered by no search, so its days "
                   f"are lower bounds.")
    if s["with_rejected_messages"]:
        out.append(f"Email Logs: {s['rejected_messages']:,} message(s) returned by {s['with_rejected_messages']:,} "
                   f"search response(s) were rejected at intake and are in no count; those searches do not count as "
                   f"complete.")
    if s["request_mismatch"] or s["request_bodies_not_trusted"]:
        out.append(f"Email Logs: {s['request_mismatch']:,} search response(s) do not match the request recorded for "
                   f"them, and {s['request_bodies_not_trusted']:,} other(s) are in a file whose request bodies do not "
                   f"line up with its responses; those searches do not count as complete.")
    m = sb["activity_match"]
    if m["state"] == "compared" and m["totals"]["in_email_logs_only"]:
        out.append(f"Email Logs: {m['totals']['in_email_logs_only']:,} of the {m['totals']['inventory_messages']:,} "
                   f"messages created in the time that both the searches and the activity exports cover completely "
                   f"have no 'processed' record in the activity evidence.")
    return out


def render_shareable(sb, top: int, where: str) -> list[str]:
    if where == "coverage":
        s, d = sb["searches"], sb["details"]
        return ["### Email Logs responses", "",
                f"{s['total']:,} search response(s): {s['complete']:,} complete, {s['possibly_truncated']:,} possibly "
                f"truncated, {s['failed']:,} failed, {s['window_not_recorded']:,} without a request body, "
                f"{s['query_not_understood']:,} with a request body that was not understood, "
                f"{s['request_mismatch']:,} that do not match the request recorded for them and "
                f"{s['request_bodies_not_trusted']:,} other(s) in a file whose request bodies do not line up with its "
                f"responses, {s['window_not_bounded']:,} "
                f"without both window bounds, {s['empty_window']:,} with an empty window, "
                f"{s['made_before_window']:,} made before their window starts, {s['no_status']:,} whose status "
                f"conditions leave no status, {s['limit_not_understood']:,} with a limit that was not understood, "
                f"{s['with_rejected_messages']:,} with messages rejected at intake; "
                f"{s['window_cut_at_search_time']:,} whose window ends after the search was made (a search returns no "
                f"message created after it, so such a window is covered only up to then), "
                f"{s['window_before_retention']:,} whose window holds time older than the {RETENTION_DAYS}-day "
                f"retention at the time of the search (that time is covered by no search). {d['details']:,} message "
                f"detail(s) of {d['messages']:,} message(s): "
                f"{d['at_event_cap']:,} at the 100-event cap, {d['without_received']:,} without a received event, "
                f"{d['failed'] + d['failed_request_not_recorded']:,} failed, {d['request_mismatch']:,} that do "
                f"not match the request recorded for them.", ""]
    if where == "totals":
        days = sb["messages_per_day"]
        if not days:
            return []
        L = ["### Messages in the Email Logs searches", "",
             f"Distinct messages per UTC day of creation, each counted once. Showing {min(len(days), max(top, 31)):,} "
             f"of {len(days):,}; all are in `email_logs_inventory.csv`.", ""]
        L += _table(["Day", "Messages", "Parent account", "Subusers", "Count is"],
                    [[x["day"], num(x["messages"]), _n(x["parent"]), _n(x["subusers"]), x["messages_are"]]
                     for x in days[:max(top, 31)]])
        return L + [""]
    if where == "sources":
        r = sb["requests"]
        if not r["requests"]:
            return []
        L = ["### Send requests (Email Logs)", "",
             f"{r['requests']:,} send request(s), {r['first_utc'] or 'no usable time'} to "
             f"{r['last_utc'] or 'no usable time'}, from {r['client_ips']:,} client "
             f"IP(s) with {r['api_keys']:,} API key(s); recipients: "
             + (f"{r['recipients']:,}" if r["recipients"] is not None else "n/a") + ". Protocols: "
             + ", ".join(f"{code(p['protocol'], 20) if not p['protocol'].startswith(OTHER_PROTOCOLS) else p['protocol']}"
                         f" {p['requests']:,}" for p in sb["protocols"]) + ".", ""]
        ips = sb["client_ips"]
        nip = (f" The {ips['not_ip_values']:,} client IP value(s) that are not IP addresses are counted in one row and "
               f"not shown." if ips["not_ip_values"] else "")
        L.append(f"Client IPs of the send requests.{nip} Showing {len(ips['top']):,} of {ips['total']:,}; all are in "
                 f"`email_logs_request_sources.csv`.")
        L.append("")
        L += _table(["Client IP", "Class", "Requests", "Recipients", "First (UTC)", "Last (UTC)"],
                    [[code(x["ip"], 45) if not str(x["ip"]).startswith(("values", "(")) else clean(x["ip"], 60),
                      clean(x["ip_class"], 40), num(x["requests"]),
                      ("≥ " if x["requests_without_recipient_count"] and x["recipients"] is not None else "")
                      + _n(x["recipients"]), x["first_utc"] or "", x["last_utc"] or ""] for x in ips["top"]])
        L.append("")
        L.append(f"User agents of the sending clients (escaped, cut at 120 characters). Showing {len(sb['user_agents']):,} "
                 f"of {sb['user_agents_total']:,}; all are in `email_logs_request_sources.csv`.")
        L.append("")
        L += _table(["User agent", "Requests"], [[code(x["useragent"], UA_SHOWN), num(x["requests"])]
                                                  for x in sb["user_agents"]])
        return L + [""]
    if where == "method":
        return ["- Email Logs: messages are counted once however many search responses return them; send requests "
                "once per request ID; searches of the parent account and of subusers are never added together, and "
                "subusers are shown only as a total."]
    return []


def write_shareable_tables(case, con, sb, res) -> list:
    from valkyrie_ir.sendgrid.report import write_csv_rows
    rows = con.execute(f"""SELECT * FROM ({_shareable_sources_sql()})
                           ORDER BY requests DESC, ip NULLS LAST, ip_class, useragent NULLS LAST, protocol NULLS LAST"""
                       ).fetchall()
    not_ip = sb["client_ips"]["not_ip_values"]
    out_rows = []
    for ip, cls, ua, proto, req, rcpt, no_count, first, last in rows:
        out_rows.append([ip if ip is not None else (NOT_IP_ROW.format(not_ip) if cls == "not an IP address"
                                                    else NOT_RECORDED),
                         cls, clean(ua, UA_SHOWN) if ua is not None else None, proto, req, rcpt, no_count,
                         _iso(first), _iso(last)])
    return [
        write_csv_rows(case, res / "email_logs_request_sources.csv",
                       ["client_ip", "ip_class", "user_agent", "protocol", "requests", "recipients",
                        "requests_without_recipient_count", "first_utc", "last_utc"], [out_rows]),
        write_csv(case, res / "email_logs_inventory.csv", sb["messages_per_day"]),
    ]


# ----- restricted ----------------------------------------------------------------------------------------------

def search_recipients_sql(ids: str) -> str:
    """The rows of email_logs_search_recipients.csv for the evidence ids ``ids`` (a comma-separated list)."""
    return f"""
        SELECT vk_cell(m.to_email) AS email, count(DISTINCT m.sg_message_id) AS messages,
               vk_cell(string_agg(DISTINCT m.status, ',' ORDER BY m.status)) AS statuses,
               strftime(min(m.created_utc), '%Y-%m-%dT%H:%M:%SZ') AS first_created_utc,
               strftime(max(m.created_utc), '%Y-%m-%dT%H:%M:%SZ') AS last_created_utc
        FROM sg_logs_message m
        WHERE m.kind = 'search' AND m.evidence_id IN ({ids}) AND coalesce(m.to_email, '') <> ''
        GROUP BY m.to_email ORDER BY m.to_email"""


def restricted_files(case, con, folder) -> list:
    """email_logs_search_recipients.csv: every recipient address in the search responses, with its statuses and
    the first and last creation time, since recipients of messages that were only searched are in no other file."""
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import recipients
    from valkyrie_ir.sendgrid.emaillogs.analysis import entries
    es = entries(case)
    if not es or not store.has_table(con, "sg_logs_message"):
        return []
    ids = ", ".join(str(int(e["evidence_id"])) for e in es)
    n = con.execute(f"SELECT count(*) FROM sg_logs_message WHERE kind = 'search' AND evidence_id IN ({ids}) "
                    f"AND coalesce(to_email, '') <> ''").fetchone()[0]
    if not n:
        return []
    recipients._cell_macros(con)
    path = recipients.write_query_csv(case, con, folder / "email_logs_search_recipients.csv",
                                      search_recipients_sql(ids))
    rejected = con.execute(f"""SELECT count(*) FROM sg_logs_reject j JOIN sg_logs_response r
                                   USING (evidence_id, response_index)
                               WHERE j.evidence_id IN ({ids}) AND j.kind = 'message' AND r.kind = 'search'"""
                           ).fetchone()[0]
    return [(path, "recipient addresses in Email Logs search results, with their statuses"
             + (f"; the {rejected:,} search message(s) that intake rejected are not in it, so it does not hold every "
                f"recipient the searches returned" if rejected else ""))]
