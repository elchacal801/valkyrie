"""Responses that do not match the request recorded for them.

The files read with a response file (request bodies, request lines) are matched to its responses by position only,
so a file with an entry missing, added or out of order describes other requests than the responses it is read
with. Two things show it:

- what the files themselves give (``request_reasons``, stored per response as ``request_mismatch``): a search whose
  request line is not a search's, a message detail whose request line is not a detail's or names another message
  ID, and a message detail that the request-body file gives a search body for (anything but null, an empty object
  or an empty string, which stand for "no body");
- what the stored messages of a search give (``by_response``): a message created outside the window of the
  search's request body, each bound included or excluded as the query writes it, or with a status outside its
  status set. A message without a usable creation time or without a status shows nothing, and neither does a
  search whose body is not recorded or was not understood.

A search that does not match is not complete (analysis._searches). When a body does not match (a search body on a
detail, or messages outside a body's window or status set), the request-body file of that evidence file does not
line up with its responses, so no other search of the file that has a body counts as complete either.
"""

from urllib.parse import unquote, urlsplit

NOT_SEARCH_LINE = "its request line is not a search's (POST .../logs)"
NOT_DETAIL_LINE = "its request line is not a message detail's (GET .../logs/SG_MESSAGE_ID)"
OTHER_MESSAGE = "its request line names another message ID"
BODY_ON_DETAIL = "the request-body file gives a search body for it"
EXAMPLES = 20


def line_parts(line: str) -> tuple[str, list[str]]:
    """(method in upper case, the path segments of the URL, percent-decoded) of a request line."""
    method, _, url = line.strip().partition(" ")
    try:
        path = urlsplit(url.strip()).path
    except ValueError:
        path = ""
    return method.upper(), [unquote(s) for s in path.split("/") if s]


def request_reasons(kind: str, line: str | None, body, message_id: str | None) -> str | None:
    """Why the request line and request body read with a response are not those of its request, or None. ``kind``
    is the response's (search or detail; a failed response is not checked), ``message_id`` a detail's
    sg_message_id."""
    why = []
    if kind == "search" and line:
        method, segs = line_parts(line)
        if method != "POST" or not segs or segs[-1] != "logs":
            why.append(NOT_SEARCH_LINE)
    elif kind == "detail":
        if line:
            method, segs = line_parts(line)
            if method != "GET" or len(segs) < 2 or segs[-2] != "logs":
                why.append(NOT_DETAIL_LINE)
            elif message_id is not None and segs[-1] != message_id:
                why.append(OTHER_MESSAGE)
        if body is not None and body != {} and body != "":     # null, {} and "" stand for "no body"
            why.append(BODY_ON_DETAIL)
    return "; ".join(why) or None


def by_response(con, ids: str) -> dict:
    """(evidence_id, response_index) -> {"kind", "reasons": [text], "body": whether a request body is among what
    does not match} for every search and message detail of the evidence ``ids`` (a SQL list of evidence numbers)
    that does not match its request."""
    out: dict = {}
    for eid, ri, kind, why in con.execute(
            f"""SELECT evidence_id, response_index, kind, request_mismatch FROM sg_logs_response
                WHERE evidence_id IN ({ids}) AND kind IN ('search', 'detail') AND request_mismatch IS NOT NULL
                ORDER BY 1, 2""").fetchall():
        out[(eid, ri)] = {"kind": kind, "reasons": [why], "body": BODY_ON_DETAIL in why}
    t = "m.created_utc"
    rows = con.execute(f"""
        SELECT r.evidence_id, r.response_index, count(*) AS stored,
               count(*) FILTER (WHERE {t} IS NOT NULL AND (
                   (r.window_lo_utc IS NOT NULL
                    AND ({t} < r.window_lo_utc OR ({t} = r.window_lo_utc AND NOT coalesce(r.window_lo_incl, false))))
                   OR (r.window_hi_utc IS NOT NULL
                       AND ({t} > r.window_hi_utc OR ({t} = r.window_hi_utc AND NOT coalesce(r.window_hi_incl, false))))
               )) AS outside,
               count(*) FILTER (WHERE r.statuses IS NOT NULL AND coalesce(m.status, '') <> ''
                                      AND NOT list_contains(r.statuses, m.status)) AS other_status
        FROM sg_logs_response r JOIN sg_logs_message m USING (evidence_id, response_index)
        WHERE r.evidence_id IN ({ids}) AND r.kind = 'search' AND m.kind = 'search' AND r.query_state = 'read'
        GROUP BY 1, 2 HAVING outside > 0 OR other_status > 0 ORDER BY 1, 2""").fetchall()
    for eid, ri, stored, outside, other_status in rows:
        x = out.setdefault((eid, ri), {"kind": "search", "reasons": [], "body": False})
        x["body"] = True
        if outside:
            x["reasons"].append(f"{outside:,} of its {stored:,} stored message(s) were created outside the window of "
                                f"its request body")
        if other_status:
            x["reasons"].append(f"{other_status:,} of its {stored:,} stored message(s) have a status outside the "
                                f"status set of its request body")
    return dict(sorted(out.items()))


def body_files(found: dict) -> dict:
    """evidence_id -> the first response of that evidence file whose request body does not match."""
    out: dict = {}
    for (eid, ri), x in found.items():
        if x["body"]:
            out.setdefault(eid, ri)
    return out


def manifest(con, eid: int, rows: list[dict]) -> dict | None:
    """What intake records of evidence ``eid`` (``rows``: its response rows): the searches and message details that
    do not match their request, the other searches with a request body in a file whose bodies do not line up, and
    the first EXAMPLES of them with the reasons. None when every response matches."""
    found = by_response(con, str(int(eid)))
    if not found:
        return None
    own = {ri for (_e, ri) in found}
    first = body_files(found).get(eid)
    others = [r["response_index"] for r in rows
              if first is not None and r["kind"] == "search" and r["response_index"] not in own
              and r["query_state"] != "not recorded"]
    return {"searches": sum(1 for x in found.values() if x["kind"] == "search"),
            "details": sum(1 for x in found.values() if x["kind"] == "detail"),
            "request_bodies_do_not_line_up": first is not None,
            "other_searches_not_trusted": len(others),
            "examples": [{"response": ri, "kind": x["kind"], "reason": "; ".join(x["reasons"])}
                         for (_e, ri), x in list(found.items())[:EXAMPLES]]}
