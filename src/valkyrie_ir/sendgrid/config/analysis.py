"""The account configuration block of the analysis (sources.PACKS: analyzed first, so the other packs can read it).

It reads the configuration evidence of the case (snapshot label, view and collection time from the manifest), and,
from the activity records analyzed before it (``sg_ev``, which holds the projected Email Logs and Event Webhook
events too), the sending window (analyze.sending_window), the sends per API key, the originating IPs and the From
domains. It writes nothing to the store; its temp tables are named vk_cfg_*.
"""

from datetime import datetime

from valkyrie_ir.sendgrid.config import catalog, leads, state
from valkyrie_ir.sendgrid.config.intake import PARENT, SNAPSHOT_SPAN_S, span_text
from valkyrie_ir.sendgrid.config.shown import Shown, _url, fields, time_problems
from valkyrie_ir.sendgrid.config.state import (COMPLETE, FILTERED, INCOMPLETE, NOT_ON_HOST, NOT_PULLED,
                                               POSSIBLY, iso)

MAX_CITED = 20
HIDDEN = "(not shown: personal or secret; compared by hash)"
TEXT_FIELDS = {"name", "username", "subject", "title", "friendly_name", "location", "teammate", "subuser",
               "subdomain", "message", "auth_method", "ip"}
HOST_FIELDS = {"url_host", "oauth_token_url_host", "domain", "hostname", "signin_url_host", "signout_url_host",
               "entity_id_host", "audience_url_host", "single_signon_url_host"}
NOT_DIFFED = {"public_key", "capabilities", "scopes_count", "scopes_in_response", "times_raw", "time_problems"}


def _window(case, con, a: dict) -> tuple[datetime, datetime, str] | None:
    """The sending window (analyze.sending_window), shared with the Email Logs block: (first, last, what its
    'processed' events are drawn from)."""
    from valkyrie_ir.sendgrid import analyze as sg_analyze
    return sg_analyze.sending_window(case, con, a)


def _activity(con, a: dict) -> dict:
    """Sends per API key, originating IPs and From domains of the activity records (None where no record has the
    column). ``keys`` is None, with the reason in ``keys_reason``, when no 'processed' record has an api_key_id;
    ``unattributed`` counts the 'processed' records without one (then each key's sends are a lower bound)."""
    avail = a.get("field_availability") or {}

    def has(f):
        return (avail.get(f) or {}).get("state") not in (None, "none")
    any_records = any((v or {}).get("present_in") or (v or {}).get("missing_in") for v in avail.values())
    out: dict = {"keys": None, "ips": None, "from_domains": None, "unattributed": None, "any_records": any_records,
                 "keys_reason": "not evaluable (no api_key_id column in the activity records)" if any_records
                 else "not evaluable (the case holds no activity records)"}
    if has("api_key_id"):
        processed, with_key = con.execute("""
            SELECT count(*), count(*) FILTER (WHERE coalesce(trim(api_key_id), '') <> '')
            FROM sg_ev WHERE event = 'processed'""").fetchone()
        if not processed:
            out["keys_reason"] = "not evaluable (no 'processed' record in the activity records)"
        elif not with_key:
            out["keys_reason"] = "not evaluable (api_key_id is empty in every 'processed' record)"
        else:
            out["unattributed"] = processed - with_key
            out["keys_reason"] = None
            rows = con.execute("""
                WITH k AS (SELECT regexp_replace(trim(api_key_id), '^SG\\.', '') AS key, event, ts_utc, record_id
                           FROM sg_ev WHERE coalesce(trim(api_key_id), '') <> '')
                SELECT key, count(*) FILTER (WHERE event = 'processed') AS sends, count(*) AS records,
                       min(ts_utc) FILTER (WHERE event = 'processed'), max(ts_utc) FILTER (WHERE event = 'processed'),
                       list(record_id ORDER BY ts_utc NULLS LAST, record_id)[1:3]
                FROM k GROUP BY 1 ORDER BY 2 DESC, 1""").fetchall()
            out["keys"] = [{"key": r[0], "sends": r[1], "records": r[2], "first": r[3], "last": r[4],
                            "record_ids": list(r[5] or [])} for r in rows if r[1]]
    if has("originating_ip"):
        # {ip: (sends, records)}: an IP can be on records that are not sends ('delivered' ...), and an export may
        # hold no 'processed' record at all (then no IP's sends are known).
        out["ips"] = {r[0]: (r[1], r[2]) for r in con.execute("""
            SELECT trim(originating_ip), count(*) FILTER (WHERE event = 'processed'), count(*)
            FROM sg_ev WHERE coalesce(trim(originating_ip), '') <> '' GROUP BY 1""").fetchall()}
        out["any_processed"] = bool(con.execute("SELECT count(*) FROM sg_ev WHERE event = 'processed'").fetchone()[0])
    if has("from_addr"):
        out["from_domains"] = {r[0]: r[1] for r in con.execute(r"""
            SELECT lower(rtrim(regexp_extract(from_addr, '@([^@\s<>"]+)', 1), '.')) AS d,
                   count(*) FILTER (WHERE event = 'processed')
            FROM sg_ev WHERE from_addr LIKE '%@%' GROUP BY 1""").fetchall() if r[0]}
    return out


DOMAIN_SOURCES = {"authenticated_domain": "authenticated domain", "link_branding": "link branding",
                  "user_email": "account e-mail"}


def mailbox_provider(d: str) -> bool:
    """Whether a domain (or a domain it is under) is a consumer or ISP mailbox provider's (knowledge.CONSUMER_DOMAINS),
    where anyone can hold an address."""
    from valkyrie_ir import knowledge
    parts = d.lower().rstrip(".").split(".")
    return any(".".join(parts[i:]) in knowledge.CONSUMER_DOMAINS for i in range(len(parts) - 1))


def _account_domains(st: dict, snaps: list[dict]) -> tuple[dict[str, set[str]], list[dict]]:
    """({view: the account's domains known from that view}, the domains not counted as theirs). The account's domains
    are the authenticated domains, link branding domains and account e-mail domain of the first snapshot of each view
    that pulled each of them with a successful response: the earliest state the case holds, never one a later
    snapshot shows first (an account e-mail changed, or a domain authenticated, between snapshots may be the
    attacker's). They are kept per view: Shown.domains applies the parent account's to a subuser's view and never a
    subuser's to the parent account. The account e-mail's domain is not counted when it is a mailbox provider's
    (gmail.com): an address there can be anyone's. Each domain not counted comes with its source and why: {domain,
    source, why ('mailbox provider' or 'later'), snapshot, view, first_snapshot}."""
    trusted: dict[str, set[str]] = {}
    skipped: dict[tuple, dict] = {}
    first: dict[tuple, str] = {}
    for s in snaps:
        objs = st.get((s["snapshot"], s["view"]), {})
        for kind, source in DOMAIN_SOURCES.items():
            c = s["kinds"].get(kind)
            if not c or c["responses"] - c["failed"] <= 0:
                continue
            f = first.setdefault((s["view"], kind), s["snapshot"])
            for o in objs.get(kind, {}).values():
                d = (o["attrs"].get("email_domain" if kind == "user_email" else "domain") or "").lower().rstrip(".")
                if not d:
                    continue
                sk = (d, s["view"])
                if kind == "user_email" and mailbox_provider(d):
                    skipped.setdefault(sk, {"domain": d, "source": source, "why": "mailbox provider",
                                            "snapshot": s["snapshot"], "view": s["view"], "first_snapshot": f})
                elif f == s["snapshot"]:
                    trusted.setdefault(s["view"], set()).add(d)
                else:
                    skipped.setdefault(sk, {"domain": d, "source": source, "why": "later", "snapshot": s["snapshot"],
                                            "view": s["view"], "first_snapshot": f})
    return trusted, [x for (d, v), x in sorted(skipped.items()) if d not in trusted.get(v, ())]


def shown_value(sh: Shown, kind: str, f: str, v):
    if v is None:
        return None
    if f.startswith("h_"):
        return HIDDEN
    if f in ("email_domain", "email_to_domain"):
        return sh.person(kind, v)
    if f in ("from_email", "reply_to"):
        return sh.sender(v)
    if f in TEXT_FIELDS:
        return sh.text(v)
    if f in ("lists", "segments"):
        return ", ".join(sh.text(x) or "" for x in v)
    if f in HOST_FIELDS:
        return sh.host(v)
    if f == "url_shown":   # as the state tables show it: the host as a domain, the path as text
        return _url({"url_shown": v, "url_host": catalog.url_host(v)}, sh)
    if f == "dns":
        return "(DNS records; see config_objects.csv)"
    if f == "events":
        return ", ".join(e for e in catalog.WEBHOOK_EVENTS if v.get(e)) or "none"
    if isinstance(v, list):   # scopes and other lists of short values
        return ", ".join(str(sh.ident(x)) for x in v)
    return sh.ident(v)   # an ID, a type, a status: a text with an e-mail address in it replaced; a number as it is


# A hashed field next to the field that shows the same change: the hashed one is left out when both changed.
TWINS = {"h_url": "url_shown", "h_email_address": "email_domain", "h_email_to_address": "email_to_domain",
         "h_oauth_token_url": "oauth_token_url_host", "h_oauth_client_id": "oauth_client_id_last4"}


def _drop_hidden_twins(diffs: list[dict]) -> list[dict]:
    shown = {(d["from_snapshot"], d["to_snapshot"], d["view"], d["kind"], d["key"], d["field"]) for d in diffs}
    return [d for d in diffs if not (d.get("field") in TWINS and (d["from_snapshot"], d["to_snapshot"], d["view"],
                                                                   d["kind"], d["key"], TWINS[d["field"]]) in shown)]


def _list_change(old, new, conv=str) -> str | None:
    """What a list change added and removed, each value as ``conv`` shows it."""
    if isinstance(old, list) and isinstance(new, list):
        add = sorted(set(map(conv, new)) - set(map(conv, old)))
        rem = sorted(set(map(conv, old)) - set(map(conv, new)))
        return "; ".join(x for x in ((("added " + ", ".join(add)) if add else ""),
                                     (("removed " + ", ".join(rem)) if rem else "")) if x) or None
    return None


def key_shown(kind: str, key, sh: Shown):
    """An object's key as the result tables show it: a teammate's username (often an e-mail address) masked as the
    report masks text, a Parse hostname as a domain, an access IP as Shown.ip shows it, a mail setting's name as a
    text; a pending invite's key (a hash) as it is; other keys (IDs, setting names) as Shown.ident shows them (an
    e-mail address in one becomes <email>)."""
    if key is None:
        return None
    if kind in ("teammate", "teammate_detail", "mail_setting"):
        return sh.text(key)
    if kind == "ip_access_activity":
        return sh.ip(key)
    if kind == "teammate_subuser_access":
        user, _, sid = str(key).rpartition("/")
        return f"{sh.text(user)}/{sid}"
    if kind == "parse_setting":
        return sh.host(key)
    if kind == "teammate_pending":
        return key
    return sh.ident(key)


def _old_list(sh: Shown, kind: str, f: str, v):
    """The old value of a list change: the list (up to 10 values), else how many values it held."""
    if not v:
        return "none (empty)"
    if len(v) > 10:
        return f"{len(v):,} {'scopes' if f == 'scopes' else 'values'}"
    return shown_value(sh, kind, f, v)


def analyze(case, con, a: dict, top: int) -> dict | None:
    from valkyrie_ir.sendgrid import analyze as sg_analyze
    from valkyrie_ir.sendgrid.report import code
    ents = state.entries(case)
    if not ents:
        return None
    state.build_entry_table(con, case)
    resp, objs = state.load(con)
    st = state.states(objs)
    names = sg_analyze.recipient_names(con)
    sh = Shown(names)

    def show(param, v):
        """A value from the evidence in a reason: a domain as the report shows domains, other text masked."""
        return sh.host(v) if param == "domain" else sh.text(v)
    snaps = state.snapshots(resp, st, show)
    sh.acct, not_counted = _account_domains(st, snaps)
    details = {(s["snapshot"], s["view"]): _detail_cover(s, st) for s in snaps}   # can change the scopes' state
    diffs = _drop_hidden_twins([d for d in state.differences(snaps, st) if d.get("field") not in NOT_DIFFED])
    cur = state.current(snaps, st, show)
    window3 = _window(case, con, a)
    window = (window3[0], window3[1]) if window3 else None
    activity = _activity(con, a)
    fx = state.facts(st, snaps)
    ld = leads.build(snaps, cur, st, diffs, window, activity, sh)

    # --- snapshots and their coverage
    snap_rows, kind_rows = [], []
    for s in snaps:
        reading = next(iter(st.get((s["snapshot"], s["view"]), {}).get("reading_key_scopes", {}).values()), None)
        rk = fields("reading_key_scopes", reading, sh) if reading else None
        ks = s["kinds"].values()
        counts = {st_: sum(1 for k in ks if k["state"] == st_)
                  for st_ in (COMPLETE, POSSIBLY, INCOMPLETE, FILTERED)}
        snap_rows.append({
            "snapshot": s["snapshot"], "view": s["view"], "collected_first_utc": iso(s["collected_first"]),
            "collected_last_utc": iso(s["collected_last"]), "date_first_utc": iso(s["date_first"]),
            "date_last_utc": iso(s["date_last"]), "region": s["region"], "evidence_ids": s["evidence_ids"],
            "collection_times_apart": s["mixed_times"],
            "endpoints_pulled": sum(1 for k in ks if k["responses"]),
            "complete": counts[COMPLETE], "possibly_incomplete": counts[POSSIBLY], "incomplete": counts[INCOMPLETE],
            "filtered": counts[FILTERED],
            "not_pulled": sum(1 for k in ks if k["state"] == NOT_PULLED and k["core"]),
            "other_not_pulled": [catalog.TITLES.get(k["kind"], k["kind"]) for k in ks
                                 if k["state"] == NOT_PULLED and not k["core"]],
            "reading_key_scopes": rk["scopes_count"] if rk else None,
            "reading_key_scopes_not_read": rk["scopes_not_ending_in_read"] if rk else None})
        for k, c in s["kinds"].items():
            row = {"snapshot": s["snapshot"], "view": s["view"], "kind": k, "what": catalog.TITLES.get(k, k),
                   "endpoint": c["endpoint"], "core": c["core"], "state": c["state"], "reason": c.get("reason") or "",
                   "responses": c["responses"], "failed_responses": c["failed"], "objects": c["objects"],
                   "evidence_ids": c["evidence_ids"]}
            if k in details[(s["snapshot"], s["view"])]:
                row.update(details[(s["snapshot"], s["view"])][k])
            kind_rows.append(row)

    # --- objects (every snapshot)
    obj_rows = []
    for (snap, view), kinds in st.items():
        for kind, os_ in kinds.items():
            for key, o in sorted(os_.items(), key=lambda x: str(x[0])):
                obj_rows.append({"snapshot": snap, "view": view, "kind": kind, "object_key": key_shown(kind, key, sh),
                                 "object": leads.label(kind, o, sh), "fields": fields(kind, o, sh),
                                 **{c: iso(o["times"].get(c)) for c in state.TIME_COLUMNS},
                                 "time_basis": o["basis"],
                                 "time_problems": "; ".join(f"{c}: {p}" for c, p in
                                                            time_problems(kind, o, sh).items()) or None,
                                 "copies": o["copies"],
                                 "differs_within_snapshot": ", ".join(o["differs"]), "evidence_id": o["evidence_id"],
                                 "record_id": o["record_id"]})
    order = {(s["snapshot"], s["view"]): i for i, s in enumerate(snaps)}
    obj_rows.sort(key=lambda r: (order.get((r["snapshot"], r["view"]), 0), r["kind"], str(r["object_key"])))

    # --- the state: per view and kind, the latest snapshot that pulled the kind
    latest = {}
    for s in snaps:
        latest[s["view"]] = s["snapshot"]
    rejected: dict[tuple, int] = {}
    for e in ents:
        k = (e.get("snapshot"), e.get("view"), e.get("kind"))
        rejected[k] = rejected.get(k, 0) + (e.get("records_rejected") or 0)
    state_tables = []
    for view, snap in latest.items():
        tables, older = {}, []
        for kind, e in sorted(cur.get(view, {}).items()):
            rows = [dict(fields(kind, o, sh), record_id=o["record_id"], time_basis=o["basis"],
                         differs_within_snapshot=", ".join(o["differs"]) or None, snapshot=o["snapshot"],
                         **(_key_usage(o["attrs"].get("api_key_id"), activity)
                            if kind in ("api_key", "api_key_detail") else {}))
                    for _, o in sorted(e["objects"].items(), key=lambda x: str(x[0]))]
            used = e.get("snapshots") or [e["snapshot"]]
            tables[kind] = {"total": len(rows), "rows": rows, "snapshot": e["snapshot"], "snapshots": used,
                            "state": e["state"], "dropped_not_in_list": e.get("dropped") or 0,
                            "rejected": sum(rejected.get((x, view, kind), 0) for x in used)}
            if kind == "template_version":
                continue
            for x in used:
                if x == snap:
                    continue
                n = sum(1 for o in e["objects"].values() if o["snapshot"] == x)
                what = catalog.TITLES.get(kind, kind)
                older.append({"kind": kind, "snapshot": x,
                              "what": what if len(used) == 1 else f"{what} of {n:,} object(s)"})
        state_tables.append({"snapshot": snap, "view": view, "tables": tables, "from_older": older})

    # --- changes
    change_rows = []
    for d in diffs:
        kind = d["kind"]
        o = (st.get((d["to_snapshot"], d["view"]), {}).get(kind, {}).get(d["key"])
             or st.get((d["from_snapshot"], d["view"]), {}).get(kind, {}).get(d["key"])) if d["key"] else None
        f = d.get("field")
        conv = (lambda x: sh.text(x) or "") if f in ("lists", "segments") else (lambda x: str(sh.ident(x)))
        lc = _list_change(d.get("old"), d.get("new"), conv) if f else None
        change_rows.append({
            "from_snapshot": d["from_snapshot"], "to_snapshot": d["to_snapshot"], "view": d["view"], "kind": kind,
            "object_key": key_shown(kind, d["key"], sh), "object": leads.label(kind, o, sh) if o else None,
            "change": d["change"], "field": (f[2:] if f and f.startswith("h_") else f),
            "old": _old_list(sh, kind, f, d.get("old")) if lc else shown_value(sh, kind, f or "", d.get("old")),
            "new": lc if lc else shown_value(sh, kind, f or "", d.get("new")), "reason": d.get("reason"),
            "between_utc": f"{d['bound_from_utc']} and {d['bound_to_utc']}",
            "record_id_old": d.get("record_id_old"), "record_id_new": d.get("record_id_new")})

    # --- timeline
    tl_rows = []
    for f in fx:
        o = f["object"]
        w = leads.where(f["time"], window)
        tl_rows.append({"time_utc": iso(f["time"]), "what": f["what"], "kind": f["kind"],
                        "object_key": key_shown(f["kind"], f["key"], sh),
                        "object": leads.label(f["kind"], o, sh), "time_basis": f["basis"], "window": w,
                        "snapshot": f["snapshot"], "snapshots": len(f["snapshots"]), "view": f["view"],
                        "record_id": f["record_id"]})

    # --- leads
    for x in ld:
        x["key"] = key_shown(x["kind"], x["key"], sh) if x["kind"] else x["key"]
    lead_rows = sorted(ld, key=lambda x: (not x["attention"], list(leads.TYPES).index(x["type"]),
                                         x["time_utc"] or "", x["text"]))

    hosts = [r["fields"].get(k) for r in obj_rows for k in ("url_host", "domain", "hostname", "oauth_token_url_host")
             if isinstance(r["fields"].get(k), str)]
    names.add_shown_hosts(hosts)
    block = {
        "snapshots": snap_rows, "endpoints": kind_rows, "state": state_tables, "changes": change_rows,
        "timeline": tl_rows, "leads": lead_rows, "objects": obj_rows,
        "window": {"first_utc": iso(window[0]), "last_utc": iso(window[1]),
                   "lead_from_utc": iso(window[0] - state.LEAD_MARGIN)} if window else None,
        "window_basis": window3[2] if window3 else None,   # what the window's 'processed' events are drawn from
        "account_domains": sorted({sh.host(d) for ds in sh.acct.values() for d in ds}),
        # the domains known from each view; an object is judged by its own view's and the parent account's
        "account_domains_by_view": {v: sorted(sh.host(d) for d in ds) for v, ds in sorted(sh.acct.items())},
        "account_domains_not_counted": [dict(x, domain=sh.host(x["domain"])) for x in not_counted],
        # an address or receiver whose place relative to the account's domains is not evaluable (none is known for
        # its view)
        "outside_not_evaluable": any(
            o["attrs"].get(f) for (_snap, view), kinds in st.items() if not sh.domains(view)
            for os_ in kinds.values() for o in os_.values()
            for f in ("email_domain", "email_to_domain", "url_host", "oauth_token_url_host")),
        "views": sorted({s["view"] for s in snaps}),
        "activity": {"any_records": activity["any_records"], "keys_evaluable": activity["keys"] is not None,
                     "keys_reason": activity["keys_reason"],
                     "sends_without_api_key_id": activity["unattributed"],
                     "ips_evaluable": activity["ips"] is not None,
                     "from_domains_evaluable": activity["from_domains"] is not None},
        "rejected": sum(e.get("records_rejected") or 0 for e in ents),
        "failed_responses": sum(e.get("failed_responses") or 0 for e in ents),
        "times_unparsed": sum(e.get("times_unparsed") or 0 for e in ents),
        "times_implausible": sum(e.get("times_implausible") or 0 for e in ents),
        "has_content": True,
    }
    block["headline_items"] = _headline(block, snaps, code)
    block["cannot_see"] = _cannot_see(block, snaps)
    return block


def _detail_cover(s: dict, st: dict) -> dict:
    """API keys whose scopes are not known in a snapshot: a key in the list without its GET /v3/api_keys/{id}, or
    whose detail response holds no 'scopes' list. keys_with_scopes counts only the keys whose scopes are known."""
    objs = st.get((s["snapshot"], s["view"]), {})
    keys = set(objs.get("api_key", {}))
    pulled = set(objs.get("api_key_detail", {}))
    det = {k for k, o in objs.get("api_key_detail", {}).items() if o["attrs"].get("scopes") is not None}
    out = {}
    lst = s["kinds"].get("api_key")
    c = s["kinds"].get("api_key_detail")
    if not keys and not pulled and c is not None and c["state"] == NOT_PULLED and lst is not None \
            and lst["state"] == COMPLETE:
        # A key list that is complete and empty leaves no scopes to pull: the scopes are complete, not "not pulled".
        c["state"], c["reason"] = COMPLETE, "the API key list is complete and holds no key"
        out["api_key_detail"] = {"keys_listed": 0, "keys_with_scopes": 0}
    if keys or pulled:
        c = s["kinds"].get("api_key_detail")
        without = sorted((keys or pulled) & (pulled - det))   # a detail response without a 'scopes' list
        if c is not None and keys:
            not_pulled = sorted(keys - pulled)
            if not pulled and c["responses"]:
                # Detail requests were made and none gave an object (each failed, or its object was rejected).
                c["state"] = INCOMPLETE
                c["reason"] = "; ".join(x for x in (f"scopes not known for any of the {len(keys)} key(s)",
                                                    c.get("reason") or "") if x)
            elif not pulled:
                c["state"], c["reason"] = NOT_PULLED, f"scopes not pulled for any of the {len(keys)} key(s)"
            elif not_pulled or without:
                c["state"] = INCOMPLETE
                c["reason"] = "; ".join(x for x in (
                    (f"scopes not pulled for {len(not_pulled)} of {len(keys)} key(s): "
                     + ", ".join(not_pulled[:MAX_CITED])) if not_pulled else "",
                    (f"the detail response holds no 'scopes' list for {len(without)} of {len(keys)} key(s), so "
                     f"their scopes are not known: " + ", ".join(without[:MAX_CITED])) if without else "") if x)
        elif c is not None and without and c["state"] == COMPLETE:
            c["state"] = INCOMPLETE
            c["reason"] = (f"the detail response holds no 'scopes' list for {len(without)} key(s), so their scopes "
                           f"are not known: " + ", ".join(without[:MAX_CITED]))
        out["api_key_detail"] = {"keys_listed": len(keys), "keys_with_scopes": len(keys & det) if keys else len(det)}
    return out


def _key_usage(key_id, activity: dict) -> dict:
    """Sends of an API key in the activity records, for its row (matched on the ID as the response gives it, never
    on the ID as shown): 'not evaluable' when no 'processed' record has an api_key_id; a lower bound ('≥ N', or
    'n/a' for none) when some of them have none."""
    if activity["keys"] is None:
        return {"sends_in_activity": activity["keys_reason"]}
    k = str(key_id or "")
    k = k[3:] if k.startswith("SG.") else k
    r = next((x for x in activity["keys"] if x["key"] == k), None)
    if activity.get("unattributed"):
        sends = f"≥ {r['sends']:,}" if r else "n/a"
    else:
        sends = r["sends"] if r else 0
    return {"sends_in_activity": sends, "first_send_utc": iso(r["first"]) if r else None,
            "last_send_utc": iso(r["last"]) if r else None}


def _headline(block: dict, snaps: list[dict], code) -> list[dict]:
    out = []
    labels = ", ".join(code(s["snapshot"]) + (f" ({code(s['view'])})" if s["view"] != PARENT else "")
                       for s in snaps[:MAX_CITED])
    out.append({"text": f"Account configuration: {len(snaps)} snapshot(s) ({labels}); state, differences and "
                        f"leads are in §11.", "attention": False})
    by_type: dict[str, list[dict]] = {}
    for x in block["leads"]:
        by_type.setdefault(x["type"], []).append(x)
    for typ, xs in by_type.items():
        att = [x for x in xs if x["attention"]]
        out.append({"text": f"Account configuration: {len(xs):,} lead(s) on {leads.TYPES[typ]}"
                            + (f", {len(att):,} of them needing attention" if att else "") + " (§11).",
                    "attention": bool(att)})
    for s in block["snapshots"]:
        if s.get("collection_times_apart"):
            out.append({"text": f"Account configuration: snapshot {code(s['snapshot'])} holds files collected from "
                                f"{s['collected_first_utc']} to {s['collected_last_utc']} under one label, further "
                                f"apart than the {span_text(SNAPSHOT_SPAN_S)} one snapshot may span, so it is not "
                                f"one state of the account: an endpoint pulled at both times reads incomplete (its "
                                f"objects are those of both pulls, and an object removed between them is still "
                                f"listed), and no difference is stated for it. Each pull needs its own --snapshot "
                                f"label.", "attention": True})
    bad = [r for r in block["endpoints"] if r["state"] in (INCOMPLETE, POSSIBLY, FILTERED)]
    if bad:
        shown = "; ".join(f"{code(r['snapshot'])}: {r['what']} {r['state']}" for r in bad[:8])
        out.append({"text": f"Account configuration: {len(bad):,} endpoint(s) are not complete in their snapshot "
                            f"({shown}{'; ...' if len(bad) > 8 else ''}): what they hold is a lower bound, and "
                            f"their differences are not comparable. See the snapshot table in §11.",
                    "attention": any(r["state"] == INCOMPLETE for r in bad)})
    for x in block["account_domains_not_counted"]:
        dom = leads.defang(x["domain"])
        if x["why"] == "mailbox provider":
            out.append({"text": f"Account configuration: the account e-mail is on {dom}, a mailbox provider's domain "
                                f"where anyone can hold an address, so it is not counted as one of the account's "
                                f"domains.", "attention": False})
        else:
            out.append({"text": f"Account configuration: {dom} ({x['source']}) first appears in snapshot "
                                f"{code(x['snapshot'])}, not in {code(x['first_snapshot'])}, the first snapshot of "
                                f"the view that pulled it, so it is not counted as one of the account's domains: "
                                f"whoever changed the account may have added it. Check who added it.",
                        "attention": True})
    if block["outside_not_evaluable"]:
        out.append({"text": f"Account configuration: {leads.NO_ACCOUNT_DOMAINS}, so whether an address or receiver is "
                            f"outside the account's domains is not evaluable.", "attention": False})
    missing = sorted({r["what"] for r in block["endpoints"] if r["state"] == NOT_PULLED and r["core"]})
    if missing:
        out.append({"text": f"Account configuration: not pulled in at least one snapshot: {', '.join(missing)}. Their "
                            f"state is not known there (not 'none'); the state in §11 shows each endpoint from the "
                            f"latest snapshot that pulled it.", "attention": False})
    if not block["activity"]["keys_evaluable"] and block["activity"]["any_records"] \
            and any(r["kind"] == "api_key" for r in block["endpoints"] if r["responses"]):
        out.append({"text": f"Account configuration: which API key sent the mail is "
                            f"{block['activity']['keys_reason']}, so no key's sends are stated.", "attention": False})
    if block["failed_responses"]:
        out.append({"text": f"Account configuration: {block['failed_responses']:,} API response(s) failed (an error "
                            f"body, or an HTTP status of 300 or more); those pages are missing from their snapshot.",
                    "attention": True})
    if block["rejected"]:
        out.append({"text": f"Account configuration: {block['rejected']:,} object(s) were rejected at intake "
                            f"(not an object, a duplicate key, no identity, or none of the endpoint's fields) and "
                            f"are not analyzed. Their endpoints read incomplete in their snapshots: an object "
                            f"missing there is not read as removed, and an empty list not as none.",
                    "attention": True})
    if block["times_unparsed"] or block["times_implausible"]:
        out.append({"text": f"Account configuration: {block['times_unparsed']:,} time value(s) in the responses could "
                            f"not be read and {block['times_implausible']:,} lie outside the plausible range, so none "
                            f"of them is used: §11 shows each as `unparsed:` or `implausible:` with the value as "
                            f"written (never as a time the object does not carry), the timeline leaves them out, and "
                            f"a lead that needs one says it could not be read.", "attention": True})
    differs = sum(1 for r in block["objects"] if r["differs_within_snapshot"])
    if differs:
        out.append({"text": f"Account configuration: {differs:,} object(s) hold different values in two copies "
                            f"within one snapshot; the copy with the latest Date header is used "
                            f"(config_objects.csv, differs_within_snapshot).", "attention": False})
    return out


def _cannot_see(block: dict, snaps: list[dict]) -> list[str]:
    out = ["Who created, changed or deleted a configuration object, and when, for objects that carry no time (API "
           "keys, teammates, subusers, Parse settings, verified senders, link branding): SendGrid keeps no customer "
           "audit log of configuration changes, and a snapshot shows only the state when it was taken.",
           "An object created and removed between two snapshots, or before the first one (for example an API key "
           "made and revoked during the incident), and when an API key was last used: the API key list has no "
           "creation or last-used time."]
    views: dict[str, int] = {}
    for s in snaps:
        views[s["view"]] = views.get(s["view"], 0) + 1
    single = [v for v, n in views.items() if n == 1]
    if single:
        # No view name here: this list goes into the shareable report too, and a subuser's view is named after it.
        what = " and ".join(x for x in (
            "the parent account" if PARENT in single else "",
            f"{sum(1 for v in single if v != PARENT)} subuser view(s)" if any(v != PARENT for v in single) else "")
            if x)
        out.append(f"What changed in the configuration of {what}: the case holds one snapshot of it, so no "
                   f"difference can be stated.")
    never = sorted({r["what"] for r in block["endpoints"] if r["state"] == NOT_PULLED
                    and r["kind"] != "reading_key_scopes"} -
                   {r["what"] for r in block["endpoints"] if r["state"] != NOT_PULLED})
    if never:
        out.append(f"The account's {', '.join(never)}: no snapshot pulled them.")
    if any(r["kind"] == "ip_access_activity" and r["responses"] for r in block["endpoints"]):
        out.append("How often an IP address tried to access the account, as which user or with which key: IP Access "
                   "Management activity holds one row per IP with its first and latest attempt only.")
    if any(r["kind"] == "contact_export" and r["responses"] for r in block["endpoints"]):
        out.append("Older contact exports: the job list holds recent jobs only, and how long a completed job stays "
                   "listed is not documented; a job missing from it is not proof that no export was made.")
    if any(r["state"] == NOT_ON_HOST for r in block["endpoints"]):
        out.append("Marketing Campaigns senders, legacy sender identities and contact exports of an EU account: "
                   "those endpoints are documented on api.sendgrid.com only.")
    return out
