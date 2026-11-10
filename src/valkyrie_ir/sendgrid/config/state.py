"""Snapshots, paging completeness, the state at each snapshot, the differences between snapshots and the facts with a
known time.

A snapshot is the set of configuration evidence intaken with one ``--snapshot`` label and view (``--on-behalf-of``,
else the parent account); its collection time is the manifest's ``collected_utc`` of its files. Its state holds, per
kind, the objects of its responses keyed by identity. The same object twice in one snapshot (a page pulled twice) is
one object; where its copies hold different values the copy with the latest Date header (else the later file) gives
the state and the object is listed as differing within the snapshot. Differences are only ever stated between two
snapshots of the same view, for a kind pulled completely in both (for a kind read one request per setting or teammate,
for the requests complete in both): anything else is "not comparable". A kind is never complete when an element of its
responses was rejected at intake, or when its responses were collected further apart than intake.SNAPSHOT_SPAN_S (the
files of one label are one state of the account; intake refuses a file that would break this, and a collection time
corrected afterward can).
"""

import json
from datetime import datetime, timedelta

from valkyrie_ir.sendgrid.config import catalog
from valkyrie_ir.sendgrid.config.intake import PARENT, SNAPSHOT_SPAN_S, span_text
from valkyrie_ir.sendgrid.config.store import TIME_COLUMNS, has_tables

COMPLETE, POSSIBLY, INCOMPLETE, NOT_PULLED, NOT_ON_HOST, FILTERED = (
    "complete", "possibly incomplete", "incomplete", "not pulled", "not available on the EU host",
    "filtered (not the whole list)")
# A detail kind and the list kind whose objects it details (same identity).
LIST_OF = {"api_key_detail": "api_key", "teammate_detail": "teammate", "template_detail": "template"}
# Kinds a subuser's view (on-behalf-of) is not asked for: the parent account's people and SSO.
PARENT_ONLY = ("subuser", "teammate", "teammate_detail", "teammate_pending", "teammate_subuser_access",
               "sso_integration")
# Kinds never listed as not pulled: a webhook's verification key is in the Event Webhook list too.
NOT_LISTED = ("event_webhook_signed",)
# Kinds read through one request per path parameter that are not detail kinds: the spam and bounce forwarding
# settings (one request each) and each teammate's subuser access (one list per teammate). Like a detail kind, their
# state and their differences are judged per request (per setting, per teammate), never for the kind as a whole.
PER_REQUEST = ("mail_forward", "teammate_subuser_access")
# The list whose objects own the requests of a PER_REQUEST kind (a teammate's subuser access belongs to the teammate).
GROUP_LIST_OF = {"teammate_subuser_access": "teammate"}
RANK = {COMPLETE: 0, POSSIBLY: 1, FILTERED: 2, INCOMPLETE: 3}
LEAD_MARGIN = timedelta(days=7)
SKIP_DIFF = ("reading_key_scopes",)
IGNORED_FIELDS = ("times_raw", "time_problems")


def parse_iso(s) -> datetime | None:
    if not s:
        return None
    if isinstance(s, datetime):
        return s
    try:
        return datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def iso(dt) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(dt, datetime) else dt


# ----- loading --------------------------------------------------------------------------------------------------------

def entries(case) -> list[dict]:
    return [e for e in case.evidence if e.get("role") == "parsed" and e.get("source_type") == "sendgrid-config"]


def build_entry_table(con, case) -> None:
    """vk_cfg_entry(evidence_id, snapshot, view, collected_utc) from the manifest (the analysis' source of these)."""
    con.execute("CREATE OR REPLACE TEMP TABLE vk_cfg_entry (evidence_id INTEGER, snapshot VARCHAR, view VARCHAR, "
                "collected_utc TIMESTAMP)")
    rows = [[e["evidence_id"], e.get("snapshot"), e.get("view"), parse_iso(e.get("collected_utc"))]
            for e in entries(case)]
    if rows:
        con.executemany("INSERT INTO vk_cfg_entry VALUES (?, ?, ?, ?)", rows)


def _entry_source(con, case) -> str:
    """The table that gives each evidence entry's snapshot, view and collection time."""
    if case is not None:
        build_entry_table(con, case)
        return "vk_cfg_entry"
    # Looked up rather than tried, so that a caller inside a transaction (an intake) is not left with an aborted one.
    if con.execute("SELECT count(*) FROM duckdb_tables() WHERE temporary AND table_name = 'vk_cfg_entry'"
                   ).fetchone()[0]:
        return "vk_cfg_entry"
    # No analysis has run on this connection: the values recorded at intake.
    return ("(SELECT evidence_id, any_value(snapshot) AS snapshot, any_value(view) AS view, "
            "max(collected_utc) AS collected_utc FROM sg_cfg_response GROUP BY 1)")


def load(con) -> tuple[list[dict], list[dict]]:
    """(responses, objects) of the configuration evidence in vk_cfg_entry, with snapshot, view and collected."""
    resp = _dicts(con, """
        SELECT r.evidence_id, r.response_index, r.kind, r.endpoint, r.path, r.query, r.host, r.region, r.http_status,
               r.date_utc, r.objects, r.page, r.failed, r.error_message, r.request_line, r.records_rejected,
               x.snapshot, x.view, x.collected_utc
        FROM sg_cfg_response r JOIN vk_cfg_entry x USING (evidence_id) ORDER BY r.evidence_id, r.response_index""")
    for r in resp:
        r["page"] = json.loads(r["page"]) if r["page"] else None
        r["query"] = json.loads(r["query"]) if r["query"] else {}
        r["params"] = catalog.match(r["path"] or "")[1]
    objs = _dicts(con, f"""
        SELECT o.evidence_id, o.ordinal, o.record_id, o.json_pointer, o.response_index, o.kind, o.object_key,
               {', '.join('o.' + c for c in TIME_COLUMNS)}, o.time_basis, CAST(o.attrs AS VARCHAR) AS attrs,
               r.date_utc, x.snapshot, x.view, x.collected_utc
        FROM sg_cfg_object o JOIN vk_cfg_entry x USING (evidence_id)
             JOIN sg_cfg_response r USING (evidence_id, response_index)
        ORDER BY o.evidence_id, o.ordinal""")
    for o in objs:
        o["attrs"] = json.loads(o["attrs"])
    return resp, objs


def _dicts(con, sql: str) -> list[dict]:
    cur = con.execute(sql)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


# ----- snapshots and completeness ---------------------------------------------------------------------------------

def snapshots(resp: list[dict], st: dict | None = None, show=None) -> list[dict]:
    """One dict per (snapshot, view), in collection order: label, view, collected and Date ranges, region, evidence
    numbers, and per kind its responses and completeness. With ``st`` (states), a kind's ``objects`` is the number of
    distinct objects of the snapshot (a page pulled twice, or a filtered request beside the whole list, counts each
    object once), None when no response of it succeeded. ``show(parameter, value)`` gives how a value from the
    evidence (a filter value, a teammate's username, an API error message) is written in a reason."""
    by: dict[tuple, dict] = {}
    for r in resp:
        s = by.setdefault((r["snapshot"], r["view"]), {"snapshot": r["snapshot"], "view": r["view"],
                                                        "collected": [], "dates": [], "regions": set(),
                                                        "evidence_ids": set(), "responses": []})
        s["collected"].append(r["collected_utc"])
        if r["date_utc"]:
            s["dates"].append(r["date_utc"])
        if r["region"]:
            s["regions"].add(r["region"])
        s["evidence_ids"].add(r["evidence_id"])
        s["responses"].append(r)
    out = []
    for s in by.values():
        col = [c for c in s["collected"] if c]
        s["collected_first"], s["collected_last"] = (min(col), max(col)) if col else (None, None)
        # The files of one label collected further apart than a snapshot may span: not one state of the account.
        s["mixed_times"] = bool(col) and (max(col) - min(col)).total_seconds() > SNAPSHOT_SPAN_S
        s["date_first"], s["date_last"] = (min(s["dates"]), max(s["dates"])) if s["dates"] else (None, None)
        s["region"] = "/".join(sorted(s["regions"])) or "not recorded"
        s["evidence_ids"] = sorted(s["evidence_ids"])
        out.append(s)
    out.sort(key=lambda s: (s["collected_first"] or datetime.max, str(s["snapshot"]), str(s["view"])))
    every = [k for k in dict.fromkeys(e.kind for e in catalog.ENDPOINTS) if k not in NOT_LISTED]
    for s in out:
        s["kinds"] = {}
        kinds = {r["kind"] for r in s["responses"]}
        core = catalog.CORE if s["view"] == PARENT else catalog.SUBUSER_CORE
        listed = every if s["view"] == PARENT else [k for k in every if k not in PARENT_ONLY]
        objs = st.get((s["snapshot"], s["view"]), {}) if st is not None else None
        for k in sorted(kinds | set(listed)):
            c = s["kinds"][k] = completeness(k, [r for r in s["responses"] if r["kind"] == k], s, show)
            c["core"] = k in core
            if objs is not None:
                c["objects"] = len(objs.get(k, {})) if c["responses"] - c["failed"] > 0 else None
    return out


def effective_limit(ep, page: dict) -> int | None:
    """The page size a response was given: the limit sent (or the documented default), or the documented maximum
    when a larger limit was sent and the page holds no more than that maximum."""
    lim = page.get("limit")
    if lim is None:
        return None
    if ep.max_limit is not None and lim > ep.max_limit and page["objects"] <= ep.max_limit:
        return ep.max_limit
    return lim


def _limit_rule(ep, pages: list[dict]) -> tuple[str, str]:
    ok = [p for p in pages if p["page"]]
    if ep.kind == "ip_access_activity":
        return _activity_rule(ok)
    lims = [(p, effective_limit(ep, p["page"])) for p in ok]
    if any(lim is not None and p["page"]["objects"] < lim for p, lim in lims):
        return COMPLETE, ""
    if ep.kind == "api_key" and any(p["page"]["limit"] is not None and p["page"]["limit"] >= catalog.MAX_API_KEYS
                                    and p["page"]["objects"] >= catalog.MAX_API_KEYS for p in ok):
        return COMPLETE, f"a full page of {catalog.MAX_API_KEYS} keys holds every key an account can have"
    if all(lim is None for _, lim in lims):
        return POSSIBLY, "no limit in the request, and the default is not documented"
    return POSSIBLY, "the page is full and the endpoint has no next page: there may be more"


def _activity_rule(ok: list[dict]) -> tuple[str, str]:
    """IP Access Management activity: the console shows the 20 most recently seen IPs, and whether the API returns
    more with a larger limit is not documented. A page of exactly 20 rows may be cut there whatever limit was sent."""
    shown = catalog.ACTIVITY_SHOWN
    best = None
    for p in ok:
        n, lim = p["page"]["objects"], p["page"]["limit"]
        lim = shown if lim is None else lim
        if n < min(lim, shown) or (shown < n < lim):
            return COMPLETE, ""
        best = best or (n, lim)
    if best and best[0] == shown:
        return POSSIBLY, (f"the page holds exactly {shown} rows: the API may return at most {shown} (the console's "
                          f"recently accessed IPs) whatever limit is sent")
    return POSSIBLY, "the page is full and the endpoint has no next page: there may be more"


def _offset_rule(ep, pages: list[dict], failed: list[dict]) -> tuple[str, str]:
    by_off: dict[int, dict] = {}
    for p in pages:
        o = p["page"].get("offset")
        if o is not None and (o not in by_off or p["page"]["objects"] > by_off[o]["page"]["objects"]):
            by_off[o] = p
    failed_off = {catalog_int(r["query"].get("offset")) or 0 for r in failed}
    o, steps = 0, 0
    while steps < 100_000:
        steps += 1
        p = by_off.get(o)
        if p is None:
            why = "failed" if o in failed_off else "was not pulled"
            return INCOMPLETE, f"the page at offset {o} {why}"
        lim = effective_limit(ep, p["page"])
        if lim is None:
            return POSSIBLY, "no limit in the request, and the default is not documented"
        if p["page"]["objects"] < lim:
            return COMPLETE, ""
        if lim <= 0:
            return POSSIBLY, "limit 0"
        o += lim   # with a limit above the documented maximum, the next page starts at offset + maximum
    return POSSIBLY, "too many pages"


def catalog_int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _cursor_of(ep, r: dict):
    """The cursor a response was requested with, as intake records it in the paging facts (a failed response has
    none: it is read again from the request)."""
    from valkyrie_ir.sendgrid.config.intake import _page
    line = r.get("request_line") or ""
    url = line.split(None, 1)[1] if len(line.split(None, 1)) == 2 else ""
    return _page(ep, r["query"] or {}, None, [], None, url).get("cursor_sent")


def _cursor_rule(ep, pages: list[dict], failed: list[dict], show=None) -> tuple[str, str, dict]:
    """Pages joined by a cursor: the first page has none; each next page is the one requested with the cursor the
    page before it gave (lastSeenID: the highest id of a full page). A teammate's subuser access is one chain per
    teammate. Returns the worst state, its reason, and {teammate: (state, reason)} ('' for the other kinds)."""
    show = show or (lambda k, v: v)
    per_user = ep.paging == "after_subuser_id"
    groups: dict = {}
    for p in pages:
        groups.setdefault(p["params"].get("username") if per_user else "", []).append(p)
    failed_at: dict = {}
    for r in failed:
        failed_at.setdefault(r["params"].get("username") if per_user else "", set()).add(_cursor_of(ep, r))
    if not groups:
        return INCOMPLETE, "every page failed", {g: (INCOMPLETE, "every page failed") for g in failed_at}
    worst = (COMPLETE, "")
    rank = {COMPLETE: 0, POSSIBLY: 1, INCOMPLETE: 2}
    results: dict = {}
    for g in sorted(set(groups) | set(failed_at), key=str):
        by_cur = {}
        for p in groups.get(g, []):
            by_cur.setdefault(p["page"].get("cursor_sent"), p)
        cur, steps, res = None, 0, None
        while steps < 100_000:
            steps += 1
            p = by_cur.get(cur)
            if p is None:
                why = "failed" if cur in failed_at.get(g, ()) else "was not pulled"
                res = (INCOMPLETE, f"the first page {why}" if cur is None else f"the page after cursor {cur} {why}")
                break
            pg = p["page"]
            if ep.paging == "lastSeenID":
                if pg["limit"] is None:
                    res = (POSSIBLY, "no limit in the request, and the default is not documented")
                    break
                if pg["objects"] < pg["limit"]:
                    res = (COMPLETE, "")
                    break
                cur = None if pg.get("highest_id") is None else str(pg["highest_id"])
                if cur is None:
                    res = (POSSIBLY, "a full page without IDs")
                    break
            else:
                if not pg.get("next_cursor"):
                    res = (COMPLETE, "")
                    break
                cur = pg["next_cursor"]
        res = res or (POSSIBLY, "too many pages")
        results[g] = res
        if g:
            res = (res[0], f"{show('username', g)}: {res[1]}" if res[1] else "")
        if rank[res[0]] > rank[worst[0]]:
            worst = res
    return worst[0], worst[1], results


def _filters_text(rs: list[dict], show=None) -> str:
    show = show or (lambda k, v: v)
    shown = sorted({f"{k}={show(k, v)}" for r in rs for k, v in ((r["page"] or {}).get("filters") or {}).items()})
    return ", ".join(shown[:5]) + (", ..." if len(shown) > 5 else "")


REJECTED_REQUEST = "its response held an object that was rejected at intake"
MIXED_REQUEST = "its responses were collected at different times under one snapshot label"


def _mixed(rs: list[dict]) -> tuple | None:
    """(first, last) collection time of responses collected further apart than a snapshot may span, else None."""
    ts = [r["collected_utc"] for r in rs if r.get("collected_utc")]
    if ts and (max(ts) - min(ts)).total_seconds() > SNAPSHOT_SPAN_S:
        return min(ts), max(ts)
    return None


def _rejected(r: dict) -> int:
    return int(r.get("records_rejected") or 0)


def completeness(kind: str, rs: list[dict], snap: dict, show=None) -> dict:
    """The state of one kind in one snapshot, from its responses (_paging gives the state of its pages). A kind is
    incomplete, whatever its pages say, when an element of a successful response was rejected at intake (the object
    is in the account and not in the state: it is never read as absent), or when its successful responses were
    collected further apart than a snapshot may span (two pulls under one label are not one state); a filtered kind
    stays filtered, with that reason added. ``rejected`` counts the rejected elements. The requests of a kind read
    per request (``groups``) are judged the same way, each by its own responses."""
    out = _paging(kind, rs, snap, show)
    ok = [r for r in rs if not r["failed"]]
    rej = sum(map(_rejected, ok))
    out["rejected"] = rej
    why = []
    if rej:
        why.append(f"{rej:,} element(s) of its response(s) were rejected at intake and are not read, so the objects "
                   f"it holds are a lower bound")
    mixed = _mixed(ok)
    if mixed:
        why.append(f"its responses were collected {span_text((mixed[1] - mixed[0]).total_seconds())} apart "
                   f"({iso(mixed[0])} to {iso(mixed[1])}) under one snapshot label, so they are not one state of the "
                   f"account: intake each pull with its own --snapshot label")
    if why and out["state"] in (COMPLETE, POSSIBLY, INCOMPLETE, FILTERED):
        before = out.get("reason") or ""
        if out["state"] != FILTERED:
            out["state"] = INCOMPLETE
        out["reason"] = "; ".join(why + ([before] if before else []))
    if "groups" in out:
        by: dict = {}
        for r in ok:
            by.setdefault(_request_group(kind, r), []).append(r)
        for g, xs in by.items():
            if g is None:
                continue
            if any(map(_rejected, xs)):
                out["groups"][g] = (INCOMPLETE, REJECTED_REQUEST)
            elif _mixed(xs):
                out["groups"][g] = (INCOMPLETE, MIXED_REQUEST)
    return out


def _paging(kind: str, rs: list[dict], snap: dict, show=None) -> dict:
    """The state of one kind in one snapshot by its pages alone. ``objects`` here sums the objects of the successful
    responses; snapshots() replaces it with the number of distinct objects. A kind read per request (PER_REQUEST)
    also gets ``groups``: {setting or teammate: (state, reason)}."""
    ep = catalog.BY_KIND[kind]
    show = show or (lambda k, v: v)
    ok = [r for r in rs if not r["failed"]]
    failed = [r for r in rs if r["failed"]]
    out = {"kind": kind, "endpoint": ep.template, "responses": len(rs), "failed": len(failed),
           "objects": sum(r["objects"] or 0 for r in ok), "evidence_ids": sorted({r["evidence_id"] for r in rs})}
    # A request with a filter (a username, a domain, a region, an id ...) returns part of the list: it never makes
    # the list complete, and the kind is "filtered" when no request asked for the whole list.
    part = [r for r in ok if (r["page"] or {}).get("filters")]
    if part and ep.paging == "next":
        # A page requested with the cursor a filtered page gave is a later page of the same filtered list (its own
        # request line carries the page token, not the filter).
        cursors = {r["page"].get("next_cursor") for r in part} - {None}
        more = True
        while more:
            more = False
            for r in ok:
                if (r["page"] or {}).get("cursor_sent") in cursors and not any(r is x for x in part):
                    part.append(r)
                    more = True
                    if r["page"].get("next_cursor"):
                        cursors.add(r["page"]["next_cursor"])
    if part:
        ok = [r for r in ok if not any(r is x for x in part)]
        failed = [r for r in failed if not catalog.filters(ep, r["query"])]
        if not ok:
            out.update(state=FILTERED, reason=f"requested with {_filters_text(part, show)}: part of the list only")
            return out
    if any(r["page"] is None for r in ok) and not (ep.detail or ep.paging == "none"):
        out.update(state=POSSIBLY, reason="the paging facts of a response are not in the store (run verify)")
        return out
    if not rs:
        if ep.us_only and snap.get("regions") == {"eu"}:
            out.update(state=NOT_ON_HOST, reason="documented on api.sendgrid.com only")
        else:
            out.update(state=NOT_PULLED, reason="no response in this snapshot")
        return out
    if not ok:
        f = failed[0]
        why = show("message", f["error_message"]) if f["error_message"] else f"HTTP {f['http_status']}"
        out.update(state=INCOMPLETE, reason=f"every response failed ({why})")
        if kind == "mail_forward":
            out["groups"] = {r["params"].get("setting"): (INCOMPLETE, "failed") for r in failed}
        elif kind == "teammate_subuser_access":
            out["groups"] = _cursor_rule(ep, ok, failed, show)[2]
        return out
    if kind == "mail_forward":
        # One request per setting: a setting is complete when its response is there, the kind when both are.
        got = {r["params"].get("setting") for r in ok}
        bad = {r["params"].get("setting") for r in failed} - got
        out["groups"] = {**{g: (INCOMPLETE, "failed") for g in bad}, **{g: (COMPLETE, "") for g in got}}
        missing = [g for g in catalog.MAIL_FORWARDS if g not in got]
        state, reason = ((INCOMPLETE, "; ".join(f"{g} {'failed' if g in bad else 'was not pulled'}" for g in missing))
                         if missing else (COMPLETE, ""))
    elif ep.detail and failed:
        # A detail request per object (a key's scopes, a teammate's scopes): a failed one leaves its object out.
        state, reason = INCOMPLETE, f"{len(failed)} of {len(rs)} response(s) failed"
    elif ep.detail or ep.paging == "none":
        state, reason = COMPLETE, ""
    elif ep.paging == "limit":
        state, reason = _limit_rule(ep, ok)
    elif ep.paging == "offset":
        state, reason = _offset_rule(ep, ok, failed)
    else:
        state, reason, groups = _cursor_rule(ep, ok, failed, show)
        if kind == "teammate_subuser_access":
            out["groups"] = groups
    if failed and state == COMPLETE and not (ep.detail or ep.paging == "none"):
        reason = f"{len(failed)} failed response(s) repeated by a successful one"
    out.update(state=state, reason=reason)
    return out


# ----- state --------------------------------------------------------------------------------------------------------

def _copy_order(o: dict):
    return (o["date_utc"] or o["collected_utc"] or datetime.min, o["evidence_id"], o["ordinal"])


def merge(copies: list[dict]) -> dict:
    """One object from its copies within a snapshot. Template versions (in the template list and in a template's
    detail) take each field from any copy that has it; other kinds compare every field."""
    copies = sorted(copies, key=_copy_order)
    last = copies[-1]
    kind = last["kind"]
    attrs: dict = {}
    differs: list[str] = []
    lean = kind == "template_version"
    keys = list(dict.fromkeys(k for c in copies for k in c["attrs"]))
    for k in keys:
        vals = [c["attrs"].get(k) for c in copies if k in c["attrs"]]
        if lean:
            vals = [v for v in vals if v is not None] or [None]
        uniq = []
        for v in vals:
            if v not in uniq:
                uniq.append(v)
        if len(uniq) > 1 and k not in IGNORED_FIELDS:
            differs.append(k)
        attrs[k] = vals[-1]
    times = {}
    for c in TIME_COLUMNS:
        vals = [x[c] for x in copies if x[c] is not None]
        if len(set(vals)) > 1:
            differs.append(c)
        times[c] = vals[-1] if vals else None
    return {"kind": kind, "key": last["object_key"], "attrs": attrs, "times": times, "basis": last["time_basis"],
            "record_id": last["record_id"], "record_ids": [c["record_id"] for c in copies],
            "evidence_id": last["evidence_id"], "copies": len(copies), "differs": differs,
            "snapshot": last["snapshot"], "view": last["view"], "collected_utc": last["collected_utc"]}


def states(objs: list[dict]) -> dict[tuple, dict[str, dict[str, dict]]]:
    """{(snapshot, view): {kind: {object_key: merged object}}}."""
    groups: dict[tuple, dict[str, dict[str, list]]] = {}
    for o in objs:
        groups.setdefault((o["snapshot"], o["view"]), {}).setdefault(o["kind"], {}).setdefault(
            o["object_key"], []).append(o)
    return {sv: {k: {key: merge(cs) for key, cs in objs_.items()} for k, objs_ in kinds.items()}
            for sv, kinds in groups.items()}


def per_request(kind: str) -> bool:
    """Whether a kind is read through one request per object or per path parameter (a detail kind, the forwarding
    settings, a teammate's subuser access): its state is merged per request across the snapshots of a view."""
    ep = catalog.BY_KIND.get(kind)
    return bool(ep and ep.detail) or kind in PER_REQUEST


def group_of(kind: str, key) -> str:
    """The request an object of a per-request kind comes from: its own key, or a teammate's username for subuser
    access (its key is 'username/subuser id')."""
    return str(key).rpartition("/")[0] if kind == "teammate_subuser_access" else key


def _request_group(kind: str, r: dict):
    """The request a response answers: the forwarding setting, the teammate, or a detail request's path parameter."""
    p = r.get("params") or {}
    if kind == "teammate_subuser_access":
        return p.get("username")
    if kind == "mail_forward":
        return p.get("setting")
    return next(iter(p.values()), None) if len(p) == 1 else None


def _scopes_known(o: dict) -> bool:
    return o["attrs"].get("scopes") is not None


def _merge_requests(prev: dict | None, kind: str, i: int, s: dict, c: dict, objs: dict) -> dict:
    """The groups of a per-request kind after snapshot ``s`` (order ``i``): each request (object, setting or teammate)
    that ``s`` pulled with a successful response replaces what an earlier snapshot held for it; the others keep the
    earlier snapshot's objects. A request that failed and that no earlier snapshot answered is kept as incomplete.
    An API key detail without a 'scopes' list leaves an earlier one with scopes in place."""
    restart = prev is None or (prev["filtered"] and c["state"] != FILTERED)
    groups = {} if restart else dict(prev["groups"])
    mine: dict = {}
    for key, o in objs.items():
        mine.setdefault(group_of(kind, key), {})[key] = o
    failed: dict = {}
    for r in s["responses"]:
        if r["kind"] != kind:
            continue
        g = _request_group(kind, r)
        if g is None:
            continue
        if r["failed"]:
            failed.setdefault(g, "its request failed")
        elif kind in PER_REQUEST:   # an empty list of a teammate's subuser access is an answer too
            mine.setdefault(g, {})
        elif _rejected(r):          # a detail response whose object was rejected at intake answers nothing
            failed[g] = REJECTED_REQUEST
    gstates = c.get("groups") or {}
    for g, os_ in mine.items():
        old = groups.get(g)
        if kind == "api_key_detail" and old is not None and not any(map(_scopes_known, os_.values())) \
                and any(map(_scopes_known, old["objects"].values())):
            continue
        st_, why = gstates.get(g, (COMPLETE, ""))
        groups[g] = {"order": i, "snapshot": s["snapshot"], "objects": os_, "state": st_, "reason": why}
    for g in set(failed) - set(mine) - set(groups):
        groups[g] = {"order": i, "snapshot": s["snapshot"], "objects": {}, "state": INCOMPLETE,
                     "reason": failed[g]}
    return {"groups": groups, "filtered": c["state"] == FILTERED, "order": i, "snapshot": s["snapshot"],
            "state": c["state"], "reason": c.get("reason") or ""}


def _finish_requests(kind: str, e: dict, show) -> dict:
    """The current-state entry of a per-request kind from its merged groups: the objects, the snapshot of each, the
    snapshots they come from, and the worst state among its requests (a forwarding setting no snapshot holds makes
    it incomplete)."""
    objects, orders = {}, {}
    for g in e["groups"].values():
        for key, o in g["objects"].items():
            objects[key] = o
            orders[key] = g["order"]
    used = sorted({(g["order"], g["snapshot"]) for g in e["groups"].values() if g["objects"]}) \
        or [(e["order"], e["snapshot"])]
    if e["filtered"]:
        state, reason = FILTERED, e["reason"]
    else:
        state, reason = COMPLETE, ""
        bad = [(g, x) for g, x in sorted(e["groups"].items(), key=lambda kv: str(kv[0]))
               if RANK.get(x["state"], 0) > RANK[COMPLETE]]
        if bad:
            state = max((x["state"] for _, x in bad), key=lambda v: RANK.get(v, 0))
            if kind == "teammate_subuser_access":   # a teammate's username is personal: shown as the report shows it
                reason = "; ".join(f"{show('username', g)}: {x['reason']}" for g, x in bad[:5])
            elif kind == "mail_forward":
                reason = "; ".join(f"{g}: {x['reason']}" for g, x in bad)
            else:
                reason = (f"{len(bad):,} detail request(s) failed, or returned an object that was rejected at intake, "
                          f"and no snapshot of this view answered them")
        if kind == "mail_forward":
            missing = [g for g in catalog.MAIL_FORWARDS if g not in e["groups"]]
            if missing:
                state, reason = INCOMPLETE, f"{', '.join(missing)}: not pulled with a successful response in any " \
                                            f"snapshot of this view"
    return {"snapshot": used[-1][1], "order": used[-1][0], "snapshots": [x[1] for x in used], "state": state,
            "reason": reason, "objects": objects, "orders": orders}


def current(snaps: list[dict], st: dict, show=None) -> dict[str, dict[str, dict]]:
    """The state the leads and the state tables read: {view: {kind: {snapshot, order, state, reason, objects}}}.

    Per view and kind, the latest snapshot that pulled the kind with at least one successful response, so that a
    later snapshot that pulled fewer endpoints never hides what an earlier one showed of the others. A kind read
    through one request per object or path parameter (API key scopes, teammate scopes, template details, the
    forwarding settings, a teammate's subuser access) is merged per request: each object (setting, teammate) from the
    latest snapshot that pulled it, so that a later snapshot that pulled some of them never hides the others; its
    entry also names every snapshot it takes objects from (``snapshots``) and the snapshot of each object
    (``orders``). A filtered pull (part of the list) is used only when no snapshot of the view pulled the whole list.
    Template versions follow the template list (else the template details). An object of a detail kind (or a
    teammate's subuser access) from an older snapshot than its list, when that list is complete, is kept only when
    the list still holds it; the API key scopes are incomplete when keys of the list have no detail with scopes."""
    show = show or (lambda k, v: v)
    views: dict[str, list] = {}
    for i, s in enumerate(snaps):
        views.setdefault(s["view"], []).append((i, s))
    out: dict[str, dict[str, dict]] = {}
    for view, ss in views.items():
        cur: dict[str, dict] = {}
        merged: dict[str, dict] = {}
        for i, s in ss:
            objs = st.get((s["snapshot"], view), {})
            for k, c in s["kinds"].items():
                if c["responses"] - c["failed"] <= 0:
                    continue
                if per_request(k):
                    if c["state"] == FILTERED and k in merged and not merged[k]["filtered"]:
                        continue
                    merged[k] = _merge_requests(merged.get(k), k, i, s, c, objs.get(k, {}))
                    continue
                if c["state"] == FILTERED and k in cur and cur[k]["state"] != FILTERED:
                    continue
                cur[k] = {"snapshot": s["snapshot"], "order": i, "state": c["state"], "reason": c.get("reason") or "",
                          "objects": objs.get(k, {})}
        for k, e in merged.items():
            lst = LIST_OF.get(k) or GROUP_LIST_OF.get(k)
            li = cur.get(lst) if lst else None
            dropped = 0
            if li is not None and li["state"] == COMPLETE:
                # A request older than a complete list that no longer holds its object (a revoked key, a removed
                # teammate) is left out.
                for g in [g for g, x in e["groups"].items() if x["order"] < li["order"] and g not in li["objects"]]:
                    dropped += len(e["groups"].pop(g)["objects"])
            d = cur[k] = _finish_requests(k, e, show)
            d["dropped"] = dropped
            if k in LIST_OF and li is not None and d["state"] != FILTERED:
                _cover(k, d, li)
            elif k == "api_key_detail" and d["state"] == COMPLETE:
                unknown = sorted(key for key, o in d["objects"].items() if not _scopes_known(o))
                if unknown:
                    d["state"] = INCOMPLETE
                    d["reason"] = (f"scopes not known for {len(unknown)} key(s) (no 'scopes' list in the detail "
                                   f"response): " + ", ".join(unknown[:20]))
        src = cur.get("template") or cur.get("template_detail")
        if src is not None and src is cur.get("template"):
            snap = snaps[src["order"]]["snapshot"]
            cur["template_version"] = dict(src, objects=st.get((snap, view), {}).get("template_version", {}))
        elif src is not None:
            versions = {}
            for tid, o in src["objects"].items():
                for vk, v in st.get((o["snapshot"], view), {}).get("template_version", {}).items():
                    if v["attrs"].get("template_id") == tid:
                        versions[vk] = v
            cur["template_version"] = dict(src, objects=versions)
        out[view] = cur
    return out


COVER = {"api_key_detail": ("scopes", "key(s)", True), "teammate_detail": ("scopes", "teammate(s)", False),
         "template_detail": ("details", "template(s)", True)}


def _cover(kind: str, d: dict, li: dict) -> None:
    """The state of a detail kind merged over the snapshots of a view, against the objects of its current list: complete
    when every object of the list has its detail (an API key with its scopes) in some snapshot, else incomplete,
    naming how many lack it (and which, for keys and templates; a teammate's username is personal)."""
    what, unit, name = COVER[kind]
    listed = set(li["objects"])
    have = {k for k, o in d["objects"].items() if kind != "api_key_detail" or _scopes_known(o)}
    missing = sorted(k for k in listed if k not in have)
    if missing:
        d["state"] = INCOMPLETE
        d["reason"] = (f"{what} not known for {len(missing)} of {len(listed)} {unit} in any snapshot of this view"
                       + (": " + ", ".join(missing[:20]) + (", ..." if len(missing) > 20 else "") if name else ""))
    else:
        d["state"], d["reason"] = COMPLETE, ""


# ----- differences ----------------------------------------------------------------------------------------------------

def _diff_fields(a: dict, b: dict) -> list[tuple[str, object, object]]:
    out = []
    lean = a["kind"] == "template_version"   # a field one copy lacks (the template list's lean versions) is unknown
    for k in list(dict.fromkeys(list(a["attrs"]) + list(b["attrs"]))):
        if k in IGNORED_FIELDS:
            continue
        if lean and (a["attrs"].get(k) is None or b["attrs"].get(k) is None):
            continue
        if a["attrs"].get(k) != b["attrs"].get(k):
            out.append((k, a["attrs"].get(k), b["attrs"].get(k)))
    for c in TIME_COLUMNS:
        if a["times"].get(c) != b["times"].get(c):
            out.append((c, iso(a["times"].get(c)), iso(b["times"].get(c))))
    return out


def differences(snaps: list[dict], st: dict) -> list[dict]:
    """Changes between the snapshots of each view. Per kind, each snapshot is compared with the latest earlier
    snapshot of the view in which the kind was complete, so that a snapshot between them that did not pull the kind,
    or pulled it in part, never hides a change; the change lies between the two collection times. A kind read per
    request (an API key's or teammate's scopes, a template's details, a forwarding setting, a teammate's subuser
    access) is compared the same way per request (per object, setting or teammate). Where no such pair exists the
    kind (or request) reads 'not comparable', with the states that prevent it: a snapshot that pulled it in part, an
    earlier snapshot that did not pull it, or snapshots after the latest one that pulled it that did not. Rows: from,
    to, view, kind, key, change (added, removed, changed, not comparable), field, old, new, reason, bound_from,
    bound_to, record IDs. A field one of the two responses does not give (an API key's or teammate's scopes) is 'not
    comparable' for that object (_changed), unless an earlier snapshot of the object gives it."""
    out = []
    views: dict[str, list[dict]] = {}
    for s in snaps:
        views.setdefault(s["view"], []).append(s)
    for view, ss in views.items():
        kinds = sorted({k for s in ss for k in s["kinds"]} - set(SKIP_DIFF))
        if "template" in kinds:
            kinds.append("template_version")   # complete when the template list is
        for k in kinds:
            out += _kind_differences(k, view, ss, st)
    pos = {(s["snapshot"], s["view"]): i for i, s in enumerate(snaps)}
    rank = {v: i for i, v in enumerate(views)}

    def span(d):
        return pos[(d["from_snapshot"], d["view"])], pos[(d["to_snapshot"], d["view"])]
    out.sort(key=lambda d: (rank[d["view"]], *span(d)))   # stable: by kind within a pair of snapshots
    # A detail response repeats the fields of its list object (an API key's name in GET /v3/api_keys and in
    # GET /v3/api_keys/{id}): a change both show is listed once, on the list kind, also when the list states it
    # between snapshots within the detail's pair (its old value leaving and its new value arriving).
    listed: dict[tuple, list] = {}
    for d in out:
        if d["change"] == "changed" and d["kind"] in LIST_OF.values():
            listed.setdefault((d["view"], d["kind"], d["key"], d["field"]), []).append((*span(d), d["old"], d["new"]))

    def repeated(d) -> bool:
        if d["change"] != "changed" or d["kind"] not in LIST_OF:
            return False
        lo, hi = span(d)
        rows = [x for x in listed.get((d["view"], LIST_OF[d["kind"]], d["key"], d["field"]), ())
                if lo <= x[0] and x[1] <= hi]
        return any(x[2] == d["old"] for x in rows) and any(x[3] == d["new"] for x in rows)
    return [d for d in out if not repeated(d)]


# The objects of a kind read per request that a 'not comparable' row counts (for a forwarding setting the row names
# it): (what, unit, whether the row names them; a teammate's username is personal).
NOT_COMPARABLE_UNITS = {**COVER, "teammate_subuser_access": ("subuser access", "teammate(s)", False)}


def _units(k: str, s: dict, view: str, st: dict) -> dict:
    """{unit: (state, reason)} of a kind in a snapshot: the kind itself (unit None), or, for a kind read per request,
    each request it answered (a detail kind: each object with its detail, and each failed request; a forwarding
    setting; a teammate's subuser access). Empty when the snapshot did not pull it."""
    ep = catalog.BY_KIND[k]
    if ep.detail:
        out = {}
        by: dict = {}
        for r in s["responses"]:
            if r["kind"] != k:
                continue
            g = _request_group(k, r)
            if g is None:
                continue
            if r["failed"]:
                out.setdefault(g, (INCOMPLETE, "its request failed"))
            elif _rejected(r):
                out[g] = (INCOMPLETE, REJECTED_REQUEST)
            else:
                by.setdefault(g, []).append(r)
        out.update({key: (COMPLETE, "") for key in st.get((s["snapshot"], view), {}).get(k, {})})
        # The detail of one object pulled at two collection times under one label is not one state of it.
        out.update({g: (INCOMPLETE, MIXED_REQUEST) for g, xs in by.items() if _mixed(xs)})
        return out
    c = s["kinds"].get("template" if k == "template_version" else k)
    if c is None or c["state"] in (NOT_PULLED, NOT_ON_HOST):
        return {}
    if k in PER_REQUEST:
        return {g: tuple(v) for g, v in (c.get("groups") or {}).items()}
    return {None: (c["state"], c.get("reason") or "")}


def _absent(k: str, s: dict) -> str:
    """The state of a request (or kind) a snapshot did not answer."""
    c = s["kinds"].get("template" if k == "template_version" else k)
    if c is None:
        return NOT_PULLED
    if c["state"] in (NOT_ON_HOST, FILTERED):
        return c["state"]
    if k in PER_REQUEST and not c.get("groups") and c["state"] != NOT_PULLED:
        return c["state"]
    return NOT_PULLED


def _expects(k: str, s: dict, u, view: str, st: dict) -> bool:
    """Whether a snapshot may hold a request it did not answer: always for a kind or a forwarding setting; for the
    detail or subuser access of an object, unless the snapshot's complete list shows the object was not there."""
    if u is None or k == "mail_forward":
        return True
    lst = LIST_OF.get(k) or GROUP_LIST_OF.get(k)
    c = s["kinds"].get(lst) if lst else None
    return not (c is not None and c["state"] == COMPLETE and u not in st.get((s["snapshot"], view), {}).get(lst, {}))


def _kind_differences(k: str, view: str, ss: list[dict], st: dict) -> list[dict]:
    """The differences of one kind across the snapshots of a view (differences())."""
    units = [_units(k, s, view, st) for s in ss]
    pairs: dict[tuple, list] = {}    # (i, j): [(unit, the latest snapshot before j whose object gives its scopes)]
    gaps: dict[tuple, list] = {}     # (i, j, reason): the units not comparable between ss[i] and ss[j]
    base: dict = {}                  # unit: the latest snapshot in which it was complete
    seen: dict = {}                  # unit: the latest snapshot that answered it
    scoped: dict = {}                # unit: the latest snapshot whose object gives every NOT_KNOWN_WHEN_NONE field

    def why(u, xs) -> str:
        parts = []
        for x in xs:
            state_ = units[x][u][0] if u in units[x] else _absent(k, ss[x])
            if state_ != COMPLETE:
                parts.append(f"{state_} in {ss[x]['snapshot']}")
        return "; ".join(parts[:5]) + (f"; and {len(parts) - 5:,} more" if len(parts) > 5 else "")
    for j, s in enumerate(ss):
        objs = st.get((s["snapshot"], view), {}).get(k, {})
        for u, (state_, _) in units[j].items():
            b = base.get(u)
            if b is not None and state_ == COMPLETE:
                pairs.setdefault((b, j), []).append((u, scoped.get(u)))
            else:
                i = b if b is not None else seen.get(u)
                if i is None:   # first answered here: the latest earlier snapshot that may have held it
                    i = next((x for x in range(j - 1, -1, -1) if _expects(k, ss[x], u, view, st)), None)
                if i is not None:
                    gaps.setdefault((i, j, why(u, (i, j))), []).append(u)
            if state_ == COMPLETE:
                base[u] = j
                o = objs.get(u)
                if o is not None and all(o["attrs"].get(f) is not None for f in NOT_KNOWN_WHEN_NONE):
                    scoped[u] = j
            seen[u] = j
    for u, p in seen.items():   # snapshots after the latest one that answered it
        later = [x for x in range(p + 1, len(ss)) if _expects(k, ss[x], u, view, st)]
        if later:
            gaps.setdefault((base.get(u, p), later[-1], why(u, later)), []).append(u)
    out = []
    for (i, j), us in sorted(pairs.items()):
        out += _compare(k, view, ss, st, i, j, us)
    for (i, j, reason), us in sorted(gaps.items(), key=lambda kv: kv[0]):
        out += _not_comparable(k, view, ss[i], ss[j], reason, us)
    return out


def _base(k: str, view: str, s1: dict, s2: dict) -> dict:
    return {"from_snapshot": s1["snapshot"], "to_snapshot": s2["snapshot"], "view": view, "kind": k,
            "bound_from_utc": iso(_kind_time(s1, k, min)), "bound_to_utc": iso(_kind_time(s2, k, max))}


def _not_comparable(k: str, view: str, s1: dict, s2: dict, reason: str, us: list) -> list[dict]:
    """'Not comparable' rows: one per kind or forwarding setting; one per pair of snapshots for the details or the
    subuser access of objects, counting them (and naming them, unless their keys are personal)."""
    base = _base(k, view, s1, s2)
    row = {"change": "not comparable", "field": None, "old": None, "new": None, "record_id_old": None,
           "record_id_new": None}
    if k not in NOT_COMPARABLE_UNITS:
        return [{**base, **row, "key": u, "reason": reason} for u in sorted(us, key=str)]
    what, unit, name = NOT_COMPARABLE_UNITS[k]
    keys = sorted(map(str, us))
    named = (" (" + ", ".join(keys[:20]) + (", ..." if len(keys) > 20 else "") + ")") if name else ""
    return [{**base, **row, "key": None, "reason": f"{reason}, for the {what} of {len(keys):,} {unit}{named}"}]


def _compare(k: str, view: str, ss: list[dict], st: dict, i: int, j: int, us: list) -> list[dict]:
    """The changes of the units ``us`` (with the snapshot that last gave their scopes) from ss[i] to ss[j], both
    complete."""
    s1, s2 = ss[i], ss[j]
    a = st.get((s1["snapshot"], view), {}).get(k, {})
    b = st.get((s2["snapshot"], view), {}).get(k, {})
    base = _base(k, view, s1, s2)
    if [u for u, _ in us] == [None]:
        return _set_changes(base, a, b, s1, s2)
    if k in PER_REQUEST:
        g = {"groups": {u: (COMPLETE, "") for u, _ in us}}
        return _request_differences(k, base, s1, s2, g, g, a, b)
    out = []
    for u, e in us:   # a detail kind: one object per request
        x, y = a.get(u), b.get(u)
        if x is None or y is None:
            continue
        rows = _changed(base, u, x, y, s1, s2)
        for f in NOT_KNOWN_WHEN_NONE:
            # Not given in ss[i] but in an earlier snapshot of the object: compared with that one.
            if e is None or e == i or x["attrs"].get(f) is not None or y["attrs"].get(f) is None:
                continue
            z = st[(ss[e]["snapshot"], view)][k][u]
            rows = [r for r in rows if r["field"] != f]
            if z["attrs"][f] != y["attrs"][f]:
                rows.append({**_base(k, view, ss[e], s2), "key": u, "change": "changed", "field": f,
                             "old": z["attrs"][f], "new": y["attrs"][f], "record_id_old": z["record_id"],
                             "record_id_new": y["record_id"]})
        out += rows
    return out


def _set_changes(base: dict, a: dict, b: dict, s1: dict, s2: dict) -> list[dict]:
    """The objects added and removed, and the fields changed, from ``a`` to ``b`` (two complete sets)."""
    out = []
    for key in sorted(set(b) - set(a), key=str):
        out.append({**base, "key": key, "change": "added", "field": None, "old": None, "new": None,
                    "record_id_old": None, "record_id_new": b[key]["record_id"]})
    for key in sorted(set(a) - set(b), key=str):
        out.append({**base, "key": key, "change": "removed", "field": None, "old": None, "new": None,
                    "record_id_old": a[key]["record_id"], "record_id_new": None})
    for key in sorted(set(a) & set(b), key=str):
        out += _changed(base, key, a[key], b[key], s1, s2)
    return out


# Fields whose None means the response did not give them (a detail response without a 'scopes' list): the value is
# not known in that snapshot, so a change to or from it cannot be stated.
NOT_KNOWN_WHEN_NONE = ("scopes",)


def _changed(base: dict, key, x: dict, y: dict, s1: dict, s2: dict) -> list[dict]:
    """The changed fields of one object between two snapshots. A field of NOT_KNOWN_WHEN_NONE that one response lacks
    reads 'not comparable' for that object, with the snapshot it is not known in, never a change to or from none."""
    out = []
    for f, old, new in _diff_fields(x, y):
        if f in NOT_KNOWN_WHEN_NONE and (old is None or new is None):
            out.append({**base, "key": key, "change": "not comparable", "field": f, "old": None, "new": None,
                        "reason": "; ".join(f"not known in {lab} (the response holds no '{f}' list)"
                                            for lab, v in ((s1["snapshot"], old), (s2["snapshot"], new)) if v is None),
                        "record_id_old": x["record_id"], "record_id_new": y["record_id"]})
            continue
        out.append({**base, "key": key, "change": "changed", "field": f, "old": old, "new": new,
                    "record_id_old": x["record_id"], "record_id_new": y["record_id"]})
    return out


def _by_request(kind: str, objs: dict) -> dict:
    """{request: {object keys}} of a kind read per request."""
    out: dict = {}
    for key in objs:
        out.setdefault(group_of(kind, key), set()).add(key)
    return out


def _request_differences(k, base, s1, s2, c1, c2, a, b) -> list[dict]:
    """The differences of a kind read per request (a forwarding setting, a teammate's subuser access), compared per
    request, for the requests complete in both snapshots (_kind_differences states the others as not comparable)."""
    out = []
    g1, g2 = c1.get("groups") or {}, c2.get("groups") or {}
    both = sorted((g for g in g1 if g in g2 and g1[g][0] == COMPLETE and g2[g][0] == COMPLETE), key=str)
    by_a, by_b = _by_request(k, a), _by_request(k, b)   # once, so the comparison is linear in the objects
    for g in both:
        out += _set_changes(base, {key: a[key] for key in by_a.get(g, ())}, {key: b[key] for key in by_b.get(g, ())},
                            s1, s2)
    return out


def _kind_time(s: dict, kind: str, pick):
    ts = [r["collected_utc"] for r in s["responses"] if r["kind"] == kind and r["collected_utc"]]
    return pick(ts) if ts else (s["collected_first"] if pick is min else s["collected_last"])


# ----- facts with a known time ------------------------------------------------------------------------------------

FACTS = {
    "event_webhook": (("created_utc", "Event Webhook created"), ("updated_utc", "Event Webhook last changed")),
    "ip_allowlist": (("created_utc", "IP added to the allowlist"), ("updated_utc", "allowlist entry last changed")),
    "ip_access_activity": (("first_utc", "first access attempt from this IP"),
                           ("last_utc", "latest access attempt from this IP")),
    "alert": (("created_utc", "alert created"), ("updated_utc", "alert last changed")),
    "legacy_sender": (("created_utc", "sender identity created"), ("updated_utc", "sender identity last changed")),
    "marketing_sender": (("created_utc", "Marketing Campaigns sender created"),
                         ("updated_utc", "Marketing Campaigns sender last changed")),
    "authenticated_domain": (("last_utc", "latest domain validation attempt"),),
    "template": (("updated_utc", "template last changed"),),
    "template_detail": (("updated_utc", "template last changed"),),
    "template_version": (("updated_utc", "template version last changed"),),
    "contact_export": (("created_utc", "contact export created"), ("updated_utc", "contact export last changed"),
                       ("last_utc", "contact export completed"), ("expires_utc", "contact export download expires")),
    "sso_integration": (("updated_utc", "SSO integration last changed"),),
    "teammate_pending": (("first_utc", "latest teammate invite or resend (expiration minus 7 days)"),
                         ("expires_utc", "teammate invite expires")),
}


def facts(st: dict, snaps: list[dict]) -> list[dict]:
    """Every timestamped fact, once (the earliest snapshot that shows it gives its record), in time order."""
    order = {(s["snapshot"], s["view"]): i for i, s in enumerate(snaps)}
    seen: dict[tuple, dict] = {}
    for sv in sorted(st, key=lambda x: order.get(x, 10 ** 9)):
        for kind, objs in st[sv].items():
            for key, o in objs.items():
                for col, what in FACTS.get(kind, ()):
                    t = o["times"].get(col)
                    if t is None:
                        continue
                    k = (sv[1], "template" if kind == "template_detail" else kind, key, col, t)
                    if k in seen:
                        seen[k]["snapshots"].append(sv[0])
                        continue
                    seen[k] = {"time": t, "what": what, "kind": kind, "key": key, "column": col,
                               "basis": o["basis"], "snapshot": sv[0], "snapshots": [sv[0]], "view": sv[1],
                               "record_id": o["record_id"], "object": o}
    return sorted(seen.values(), key=lambda f: (f["time"], f["kind"], str(f["key"]), f["column"]))


# ----- for the other packs ----------------------------------------------------------------------------------------

def _latest_copies(con, src: str, kinds: tuple[str, ...]) -> list[dict]:
    """The objects of ``kinds``, one per (snapshot, view, kind, key): the copy the state uses (merge(): the latest
    Date header, else the later collection time, evidence and ordinal), in evidence and ordinal order."""
    rows = _dicts(con, f"""
        SELECT o.evidence_id, o.ordinal, o.kind, o.object_key, o.record_id, o.created_utc, o.updated_utc,
               CAST(o.attrs AS VARCHAR) AS attrs, r.date_utc, x.snapshot, x.view, x.collected_utc
        FROM sg_cfg_object o JOIN {src} x USING (evidence_id)
             JOIN sg_cfg_response r USING (evidence_id, response_index)
        WHERE o.kind IN ({', '.join(f"'{k}'" for k in kinds)})""")
    best: dict[tuple, dict] = {}
    for r in sorted(rows, key=_copy_order):
        best[(r["snapshot"], r["view"], r["kind"], r["object_key"])] = r
    return sorted(best.values(), key=lambda r: (r["evidence_id"], r["ordinal"]))


def event_webhooks(con, case=None) -> list[dict]:
    """The Event Webhooks of every snapshot, one per (snapshot, view, webhook), each from the copy the state uses
    (the latest Date header) when a snapshot holds the settings more than once."""
    if not has_tables(con):
        return []
    src = _entry_source(con, case)
    rows = _latest_copies(con, src, ("event_webhook", "event_webhook_signed"))
    signed = {}
    for r in rows:
        if r["kind"] == "event_webhook_signed":
            a = json.loads(r["attrs"])
            if a.get("public_key"):
                signed[(r["snapshot"], r["view"], a.get("id") or r["object_key"])] = a
    out = []
    for r in rows:
        if r["kind"] != "event_webhook":
            continue
        a = json.loads(r["attrs"])
        k = (r["snapshot"], r["view"], r["object_key"])
        key = a.get("public_key")
        sha = a.get("public_key_sha256")
        if not key and k in signed:
            key, sha = signed[k]["public_key"], signed[k]["public_key_sha256"]
        out.append({"webhook_id": r["object_key"], "enabled": a.get("enabled"), "events": a.get("events") or {},
                    "url_host": a.get("url_host"), "created_utc": r["created_utc"], "updated_utc": r["updated_utc"],
                    "public_key": key or None, "public_key_sha256": sha if key else None,
                    "snapshot": r["snapshot"], "view": r["view"], "collected_utc": r["collected_utc"],
                    "evidence_id": r["evidence_id"], "record_id": r["record_id"]})
    return out


def subusers(con, case=None) -> list[dict]:
    if not has_tables(con):
        return []
    src = _entry_source(con, case)
    out = []
    for r in _latest_copies(con, src, ("subuser",)):
        a = json.loads(r["attrs"])
        out.append({"id": r["object_key"], "username": a.get("username"), "region": a.get("region"),
                    "disabled": a.get("disabled"), "snapshot": r["snapshot"], "view": r["view"],
                    "evidence_id": r["evidence_id"]})
    return out
