"""The account configuration pack in the reports: intake lines, the full report's places (section 11 and the
sub-sections of sections 3, 4 and 13), its CSV tables and JSON block, the shareable report's section 11 and table,
and the files of the restricted folder."""

import json

from valkyrie_ir.sendgrid.config import catalog
from valkyrie_ir.sendgrid.config.intake import DATE_TOLERANCE_S, PARENT, SNAPSHOT_SPAN_S, date_gap_s, span_text
from valkyrie_ir.sendgrid.config.shown import TIME_PROBLEMS

JSON_CAP = 200
NO_WINDOW = "no 'processed' event in the records it is read from"
# The columns of the CSV tables as the analysis writes their rows, for a table without rows.
TABLE_COLUMNS = {
    "config_snapshots.csv": ("snapshot", "view", "kind", "what", "endpoint", "core", "state", "reason", "responses",
                             "failed_responses", "objects", "evidence_ids"),
    "config_objects.csv": ("snapshot", "view", "kind", "object_key", "object", "fields", "created_utc", "updated_utc",
                           "first_utc", "last_utc", "expires_utc", "time_basis", "time_problems", "copies",
                           "differs_within_snapshot", "evidence_id", "record_id"),
    "config_changes.csv": ("from_snapshot", "to_snapshot", "view", "kind", "object_key", "object", "change", "field",
                           "old", "new", "reason", "between_utc", "record_id_old", "record_id_new"),
    "config_leads.csv": ("type", "attention", "text", "kind", "key", "time_utc", "where", "snapshot", "record_ids"),
    "config_timeline.csv": ("time_utc", "what", "kind", "object_key", "object", "time_basis", "window", "snapshot",
                            "snapshots", "view", "record_id"),
    "account_configuration.csv": ("snapshot", "view", "collected_utc", "what", "objects", "indicator", "value"),
}
PEOPLE_KINDS = ("teammate", "teammate_detail", "teammate_pending", "teammate_subuser_access", "subuser",
                "user_profile", "user_email", "user_username", "alert", "mail_forward")
PEOPLE_FIELDS = ("username", "email", "email_to", "first_name", "last_name", "phone", "address", "address2", "city",
                 "state", "zip", "country", "company", "website", "user_type", "is_admin", "user_id")
SENDER_KINDS = ("verified_sender", "marketing_sender", "legacy_sender")
SENDER_FIELDS = ("id", "nickname", "from_email", "from_name", "reply_to", "reply_to_name", "address", "address2",
                 "address_2", "city", "state", "zip", "country", "verified", "locked")
SECRET_KINDS = ("teammate_pending", "contact_export", "event_webhook", "parse_setting", "webhook_security_policy",
                "sso_integration")
SSO_URLS = (("signin_url", "SSO sign-in URL"), ("signout_url", "SSO sign-out URL"), ("entity_id", "SSO entity ID"),
            ("single_signon_url", "SSO single sign-on URL"), ("audience_url", "SSO audience URL"))


# ----- intake output ---------------------------------------------------------------------------------------------

def intake_lines(e: dict) -> list[str]:
    d = e.get("date_headers") or {}
    when = (f"Date header {d['first_utc']}" + (f" to {d['last_utc']}" if d.get("last_utc") != d["first_utc"] else "")
            if d.get("first_utc") else "no Date header (no headers file)")
    return [f"configuration snapshot {e.get('snapshot')!r} ({e.get('view')}), collected {e.get('collected_utc')}: "
            f"{catalog.TITLES.get(e.get('kind'), e.get('kind'))} (GET {e.get('endpoint')}), "
            f"{e.get('responses', 0):,} response(s), {e.get('failed_responses', 0):,} failed; {when}",
            f"{e.get('records_parsed', 0):,} object(s) read, {e.get('records_rejected', 0):,} rejected"
            + (f"; same content as evidence {e['same_content_as']}: read again as a repeated observation (its "
               f"objects have record IDs of their own)" if e.get("same_content_as") is not None else "")]


def intake_warnings(e: dict) -> tuple[list[str], list[str]]:
    eid = e["evidence_id"]
    w, notes = [], []
    if e.get("failed_responses"):
        f = (e.get("failures") or [{}])[0]
        w.append(f"evidence {eid}: {e['failed_responses']:,} response(s) failed (an error body, an HTTP status of 300 "
                 f"or more, or a key given twice; the first: response {f.get('response')}, {f.get('error_message')}). "
                 f"Those pages are missing, so the endpoint is incomplete in the snapshot: pull them again into a "
                 f"new file and intake it with the same --snapshot (a file collected more than "
                 f"{span_text(SNAPSHOT_SPAN_S)} from the snapshot's other files is refused: pull the endpoint again "
                 f"whole under a new label then)")
    if e.get("records_rejected"):
        ex = "; ".join(f"{x['json_pointer']}: {x['reason']}" for x in (e.get("reject_examples") or [])[:3])
        w.append(f"evidence {eid}: {e['records_rejected']:,} object(s) rejected and not analyzed ({ex}); the "
                 f"endpoint is incomplete in the snapshot, and an object missing from it is not read as removed")
    gap = date_gap_s(e)
    if gap is not None and gap > DATE_TOLERANCE_S:
        w.append(f"evidence {eid}: a response's Date header is {gap / 3600:,.1f} hours from --collected-utc "
                 f"{e.get('collected_utc')}; check the collection time (evidence annotate --collected-utc)")
    if (e.get("date_headers") or {}).get("responses_without") and e.get("sidecars") is not None \
            and any(s.get("role") == "headers" for s in e.get("sidecars") or []):
        notes.append(f"evidence {eid}: {e['date_headers']['responses_without']:,} response(s) without a Date header")
    if not any(s.get("role") == "headers" for s in e.get("sidecars") or []):
        notes.append(f"evidence {eid}: no response headers were kept (NAME.headers.txt or --headers), so SendGrid's "
                     f"Date and the HTTP status are not recorded")
    if e.get("times_unparsed"):
        notes.append(f"evidence {eid}: {e['times_unparsed']:,} time value(s) could not be read and are not used")
    if e.get("times_implausible"):
        w.append(f"evidence {eid}: {e['times_implausible']:,} time value(s) lie outside the plausible range and are "
                 f"not used")
    notes += [f"evidence {eid}: {n}" for n in e.get("notes") or []]
    return w, notes


# ----- the full report -----------------------------------------------------------------------------------------------

def _f():
    from valkyrie_ir.sendgrid import report as r
    return r


def _cell(v, how: str = "code", limit: int = 80) -> str:
    r = _f()
    if v is None:
        return {"time": "time unknown", "opt": "", "scopes": "not known", "outside": "not evaluable"}.get(how, "n/a")
    if how == "outside":
        how = "bool"
    if how == "scopes":
        how = "num"
    if how in ("time", "opt"):
        problem, sep, raw = str(v).partition(": ")
        if sep and problem in TIME_PROBLEMS:   # a time the response gives that could not be read: as written
            return f"{problem}: {r.code(raw, 90)}"
        return str(v)
    if how == "host":
        return r.defang(v)
    if how == "bool":
        return "yes" if v is True else "no" if v is False else r.code(v, 20)
    if how == "num":   # a count, or a text the analysis wrote in its place ('≥ 3', 'n/a', 'not pulled')
        return r.num(v) if isinstance(v, int) and not isinstance(v, bool) else \
            r.clean(v, limit) if isinstance(v, str) else r.code(v, limit)
    if how == "caps":   # capability names hold commas: joined with semicolons
        return "; ".join(str(x) for x in v) if isinstance(v, list) and v else (
            "none the report names" if isinstance(v, list) else r.clean(v, limit))
    if how == "list":   # values from the evidence (DNS record names): each in a code span
        return ", ".join(r.code(x, 60) for x in v) if isinstance(v, list) and v else ("none" if isinstance(v, list)
                                                                                       else r.code(v, limit))
    if how == "rid":
        return f"`{str(v)[:16]}…`"
    if how == "url":
        return r.code(str(v).translate(r._DOTS), 160)
    return r.code(v, limit)


# (title, kinds, columns: (header, field, how))
_RID = ("record_id", "record_id", "rid")
_OUTSIDE = ("Outside the account's domains", "outside_account_domains", "outside")
STATE_TABLES = (
    ("API keys", ("api_key",), (("ID", "api_key_id", "code"), ("Name", "name", "code"),
                                ("Scopes", "scopes_count", "scopes"), ("Can", "capabilities", "caps"),
                                ("Sends in the activity records", "sends_in_activity", "num"),
                                ("First send (UTC)", "first_send_utc", "opt"),
                                ("Last send (UTC)", "last_send_utc", "opt"), ("record_id", "record_id", "rid"))),
    ("Teammates", ("teammate",),
     (("Username", "username", "code"), ("E-mail", "email", "host"), _OUTSIDE, ("Type", "user_type", "code"),
      ("Admin", "is_admin", "bool"), ("Scopes", "scopes_count", "scopes"), ("Can", "capabilities", "caps"), _RID)),
    ("Pending teammate invites", ("teammate_pending",),
     (("E-mail", "email", "host"), _OUTSIDE, ("Admin", "is_admin", "bool"), ("Scopes", "scopes_count", "scopes"),
      ("Can", "capabilities", "caps"),
      ("Latest invite or resend (UTC)", "latest_invite_or_resend_utc", "time"),
      ("Expires (UTC)", "expires_utc", "time"), _RID)),
    ("Teammates' subuser access", ("teammate_subuser_access",),
     (("Teammate", "teammate", "code"), ("Subuser ID", "subuser_id", "code"), ("Subuser", "subuser", "code"),
      ("Permission", "permission_type", "code"), ("Scopes", "scopes_count", "scopes"),
      ("Disabled", "disabled", "bool"), _RID)),
    ("Subusers", ("subuser",),
     (("ID", "id", "code"), ("Username", "username", "code"), ("E-mail", "email", "host"), _OUTSIDE,
      ("Region", "region", "code"), ("Disabled", "disabled", "bool"), _RID)),
    ("Account", ("user_email", "user_username", "user_account", "user_credits", "user_profile"),
     (("What", "_what", "plain"), ("Value", "_value", "plain"), _RID)),
    ("Event Webhooks", ("event_webhook",),
     (("ID", "id", "code"), ("Name", "friendly_name", "code"), ("Enabled", "enabled", "bool"), ("URL", "url", "url"),
      ("Outside the account's domains", "outside_account_domains", "outside"), ("Sends", "events_sent", "list"),
      ("Verification key (SHA-256)", "signature_key_sha256", "rid"),
      ("OAuth client ID (last 4)", "oauth_client_id_last4", "code"),
      ("OAuth token host", "oauth_token_url_host", "host"),
      ("Created (UTC)", "created_utc", "time"), ("Changed (UTC)", "updated_utc", "time"), _RID)),
    ("Webhook security policies", ("webhook_security_policy",),
     (("ID", "id", "code"), ("Name", "name", "code"), ("OAuth", "oauth", "bool"), ("Signature", "signature", "bool"),
      ("Verification key (SHA-256)", "signature_key_sha256", "rid"),
      ("OAuth client ID (last 4)", "oauth_client_id_last4", "code"),
      ("OAuth token host", "oauth_token_url_host", "host"), _RID)),
    ("Inbound Parse settings", ("parse_setting",),
     (("Hostname", "hostname", "host"), ("URL", "url", "url"),
      ("Outside the account's domains", "outside_account_domains", "outside"), ("Spam check", "spam_check", "bool"),
      ("Send raw", "send_raw", "bool"), _RID)),
    ("IP Access Management allowlist", ("ip_allowlist",),
     (("ID", "id", "code"), ("IP", "ip", "code"), ("Added (UTC)", "created_utc", "time"),
      ("Changed (UTC)", "updated_utc", "time"), ("record_id", "record_id", "rid"))),
    ("IP Access Management activity", ("ip_access_activity",),
     (("IP", "ip", "code"), ("Allowed", "allowed", "bool"), ("Auth method", "auth_method", "code"),
      ("Location", "location", "code"), ("First attempt (UTC)", "first_utc", "time"),
      ("Latest attempt (UTC)", "last_utc", "time"), ("record_id", "record_id", "rid"))),
    ("Senders", ("verified_sender", "marketing_sender", "legacy_sender"),
     (("Kind", "_kind", "plain"), ("ID", "id", "code"), ("From", "from", "url"), ("Reply-To", "reply_to", "url"),
      ("Verified", "verified", "bool"), ("Created (UTC)", "created_utc", "time"),
      ("Changed (UTC)", "updated_utc", "time"), ("record_id", "record_id", "rid"))),
    ("Authenticated domains and link branding", ("authenticated_domain", "link_branding"),
     (("Kind", "_kind", "plain"), ("ID", "id", "code"), ("Domain", "domain", "host"),
      ("Subdomain", "subdomain", "code"), ("User", "username", "code"), ("Valid", "valid", "bool"),
      ("Default", "default", "bool"), ("DNS records", "dns_records", "num"),
      ("Invalid DNS records", "dns_invalid", "list"), ("Last validation (UTC)", "last_validation_attempt_utc", "time"),
      _RID)),
    ("Templates", ("template", "template_detail"),
     (("ID", "id", "code"), ("Name", "name", "code"), ("Generation", "generation", "code"),
      ("Versions", "versions", "num"), ("Changed (read as UTC)", "updated_utc", "time"),
      ("Time basis", "time_basis", "code"), _RID)),
    ("Template versions", ("template_version",),
     (("Template", "template_id", "code"), ("ID", "id", "code"), ("Name", "name", "code"),
      ("Subject", "subject", "code"), ("Active", "active", "num"), ("Changed (read as UTC)", "updated_utc", "time"),
      ("HTML length", "html_length", "num"), _RID)),
    ("Contact export jobs", ("contact_export",),
     (("ID", "id", "code"), ("Status", "status", "code"), ("Type", "export_type", "code"),
      ("Lists and segments", "_lists", "plain"), ("Contacts", "contact_count", "num"),
      ("Download links", "download_links", "num"),
      ("Created (UTC)", "created_utc", "time"), ("Completed (UTC)", "completed_utc", "time"),
      ("Expires (UTC)", "expires_utc", "time"), ("record_id", "record_id", "rid"))),
    ("Alerts", ("alert",), (("ID", "id", "code"), ("Type", "type", "code"), ("To", "email_to", "host"), _OUTSIDE,
                            ("Created (UTC)", "created_utc", "time"), ("Changed (UTC)", "updated_utc", "time"),
                            _RID)),
    ("Mail settings and forwarding", ("mail_setting", "mail_forward"),
     (("Setting", "_name", "plain"), ("Kind", "_kind", "plain"), ("Enabled", "enabled", "bool"),
      ("Forwards to", "_to", "plain"), ("Outside the account's domains", "_outside", "plain"), _RID)),
    ("SSO integrations", ("sso_integration",),
     (("ID", "id", "code"), ("Name", "name", "code"), ("Enabled", "enabled", "bool"),
      ("Completed", "completed", "bool"),
      ("Sign-in host", "signin_url_host", "host"), ("Changed (UTC)", "updated_utc", "time"),
      _RID)),
)


def public(fields: dict) -> dict:
    """The fields of an object as the outputs hold them: without the keys the report only joins rows on."""
    return {k: v for k, v in fields.items() if not k.startswith("_")}


def _merge_detail(tables: dict, kind: str, detail: str, key: str) -> list[dict]:
    """List rows with the scopes of the detail responses; detail rows alone when the list was not pulled. Rows are
    joined on their object (``_join``, which shown.fields gives the kinds whose shown key can be masked), else on
    ``key``: never on a masked value, which two objects can share."""
    def ident(r):
        return r.get("_join") or r.get(key)
    rows = [dict(r) for r in (tables.get(kind) or {}).get("rows", [])]
    det = {ident(r): r for r in (tables.get(detail) or {}).get("rows", [])}
    if not rows:
        return [dict(r) for r in det.values()]
    for r in rows:
        d = det.get(ident(r))
        if d:
            for f in ("scopes_count", "capabilities"):
                r[f] = d.get(f)
        else:
            r["scopes_count"] = "not pulled"
            r["capabilities"] = "not pulled"
    return rows


def _rows_for(title: str, kinds: tuple, tables: dict) -> list[dict]:
    r = _f()
    if kinds == ("api_key",):
        return _merge_detail(tables, "api_key", "api_key_detail", "api_key_id")
    if kinds == ("teammate",):
        return _merge_detail(tables, "teammate", "teammate_detail", "username")
    if kinds == ("template", "template_detail"):
        rows = {x.get("_join") or x.get("id"): x for x in (tables.get("template_detail") or {}).get("rows", [])}
        rows.update({x.get("_join") or x.get("id"): x for x in (tables.get("template") or {}).get("rows", [])})
        return list(rows.values())
    out = []
    for k in kinds:
        for row in (tables.get(k) or {}).get("rows", []):
            row = dict(row, _kind=catalog.TITLES.get(k, k))
            if k == "user_email":
                row.update(_what="account e-mail", _value=_cell(row.get("email"), "host"))
            elif k == "user_username":
                row.update(_what="username (user ID)",
                           _value=f"{_cell(row.get('username'))} ({_cell(row.get('user_id'))})")
            elif k == "user_account":
                row.update(_what="account type, reputation",
                           _value=f"{_cell(row.get('type'))}, {_cell(row.get('reputation'), 'num')}")
            elif k == "user_credits":
                row.update(_what="credits used of total (remaining)",
                           _value=f"{_cell(row.get('used'), 'num')} of {_cell(row.get('total'), 'num')} "
                                  f"({_cell(row.get('remain'), 'num')}); reset {_cell(row.get('reset_frequency'))}")
            elif k == "user_profile":
                pf = row.get("personal_fields_filled") or []
                row.update(_what="profile fields filled (values in the restricted folder)",
                           _value=", ".join(pf) or "none")
            elif k in ("mail_setting", "mail_forward"):
                # A mail setting has no address; a forwarding setting without one forwards to nobody.
                to = row.get("email") if k == "mail_forward" else None
                row.update(_name=r.code(row.get("name") or row.get("setting"), 40),
                           _to=_cell(to, "host") if to else "",
                           _outside=_cell(row.get("outside_account_domains"), "outside") if to else "")
            elif k == "contact_export":
                names = (row.get("lists") or []) + (row.get("segments") or [])
                row.update(_lists=", ".join(r.code(x, 40) for x in names) or "none")
            out.append(row)
    return out


def _table(headers, rows) -> list[str]:
    return _f()._table(headers, rows)


def _view(v, limit: int = 80) -> str:
    """A view: the parent account as it is; a subuser's view, which holds text given at intake (--on-behalf-of, shown
    as shown.intake_labels says), in a code span, as the snapshot labels are."""
    return PARENT if v == PARENT else _f().code(v, limit)


def _obj(s) -> str:
    """An object's label in a code span, its dots defanged (labels hold domains)."""
    r = _f()
    return r.code(str(s).translate(r._DOTS), 160) if s else "*(empty)*"


DEFANGED_FIELDS = {"url_shown", "url_host", "oauth_token_url_host", "domain", "hostname", "signin_url_host",
                   "signout_url_host", "entity_id_host", "audience_url_host", "single_signon_url_host",
                   "email_domain", "email_to_domain"}


def _value(c: dict, which: str) -> str:
    if not c.get("field"):
        return ""
    v = c.get(which)
    if v is None:
        return "none" if c["change"] == "changed" else ""
    return _cell(v, "url") if c["field"] in DEFANGED_FIELDS else _cell(v, "code", 80)


def render(block, top: int, where: str) -> list[str]:
    if where == "coverage":
        return _render_coverage(block)
    if where == "timeline":
        return _render_timeline(block, top)
    if where == "section":
        return _render_section(block, top)
    if where == "method":
        return _render_method(block)
    return []


def _render_coverage(block) -> list[str]:
    r = _f()
    L = ["### Configuration snapshots\n"]
    for s in block["snapshots"]:
        L.append(f"- Snapshot {r.code(s['snapshot'], 64)} ({_view(s['view'])}), collected "
                 f"{s['collected_first_utc']}"
                 + (f" to {s['collected_last_utc']}" if s["collected_last_utc"] != s["collected_first_utc"] else "")
                 + f": {s['endpoints_pulled']:,} endpoint(s) pulled; {s['complete']:,} complete, "
                 f"{s['possibly_incomplete']:,} possibly incomplete, {s['incomplete']:,} incomplete, "
                 f"{s['filtered']:,} filtered, and {s['not_pulled']:,} of the core set and "
                 f"{len(s['other_not_pulled']):,} other(s) not pulled (§11).")
    L.append("- A configuration snapshot is the state of the account when it was pulled; it covers no time span.")
    L.append("")
    return L


def _render_timeline(block, top: int) -> list[str]:
    r = _f()
    L = ["### Account changes with a known time\n"]
    rows = block["timeline"]
    w = block["window"]
    wtext = (f"The sending window is {w['first_utc']} to {w['last_utc']} (the first to the last 'processed' event "
             f"of {block.get('window_basis') or 'the analyzed records'}); 'before' means the 7 days before it, from "
             f"{w['lead_from_utc']}." if w else
             f"The sending window is not known ({block.get('window_not_known') or NO_WINDOW}).")
    bad = (block.get("times_unparsed") or 0) + (block.get("times_implausible") or 0)
    left = (f" {bad:,} time value(s) the responses give could not be read or lie outside the plausible range, and "
            f"are left out (§11 shows them as written)." if bad else "")
    if not rows:
        L += [f"No object in the snapshots carries a time{' that could be read' if bad else ''}. {wtext}{left}", ""]
        return L
    shown = rows[:top]
    L.append(f"Times the configuration objects carry (most have none: see §11). {wtext}{left} Showing "
             f"{len(shown):,} of {len(rows):,}; all of them are in `config_timeline.csv`.\n")
    L += _table(["Time (UTC)", "What", "Object", "Time basis", "Window", "Snapshot", "record_id"],
                [[x["time_utc"], r.clean(x["what"], 80), _obj(x["object"]), r.clean(x["time_basis"], 60),
                  r.clean(x["window"], 60), r.code(x["snapshot"], 40), _cell(x["record_id"], "rid")] for x in shown])
    L.append("")
    return L


def _render_section(block, top: int) -> list[str]:
    r = _f()
    L: list[str] = []
    w = L.append
    w("Each snapshot is the state of part of the account at its collection time. Objects without a time say nothing "
      "about when they were made; differences are stated only between two snapshots of the same view, for an "
      "endpoint pulled completely in both. Personal e-mail addresses are shown as their domain (`<teammate>@...`); "
      "names, phone numbers, postal addresses, invite tokens, download links and full webhook URLs are in the "
      "restricted folder of `valkyrie-ir sendgrid recipients --include-personal-data` only.\n")
    w("### Snapshots\n")
    L += _table(["Snapshot", "View", "Collected (UTC)", "Date headers (UTC)", "Region", "Endpoints", "Complete",
                 "Possibly incomplete", "Incomplete", "Filtered", "Not pulled (core)", "Reading key scopes"],
                [[r.code(s["snapshot"], 64), _view(s["view"]), s["collected_first_utc"] or "",
                  (f"{s['date_first_utc']} to {s['date_last_utc']}" if s["date_first_utc"] else "not recorded"),
                  r.clean(s["region"], 30), r.num(s["endpoints_pulled"]), r.num(s["complete"]),
                  r.num(s["possibly_incomplete"]), r.num(s["incomplete"]), r.num(s["filtered"]),
                  r.num(s["not_pulled"]),
                  "not pulled" if s["reading_key_scopes"] is None else
                  f"{s['reading_key_scopes']:,}" + (f" ({len(s['reading_key_scopes_not_read']):,} not ending in "
                                                     f"'.read')" if s["reading_key_scopes_not_read"] else "")]
                 for s in block["snapshots"]])
    w("")
    gaps = [e for e in block["endpoints"] if e["state"] != "complete" and (e["core"] or e["state"] != "not pulled")]
    if gaps:
        w(f"Endpoints that are not complete in a snapshot ({len(gaps):,}; every endpoint is in "
          f"`config_snapshots.csv`). 'Not pulled' means the state is not known, never that there is none; "
          f"'filtered' means the requests asked for part of the list only.\n")
        L += _table(["Snapshot", "View", "What", "Request", "State", "Why"],
                    [[r.code(e["snapshot"], 64), _view(e["view"]), r.clean(e["what"], 60),
                      f"`GET {e['endpoint']}`", e["state"],
                      # a reason can hold evidence values (a cursor, filter values, API key IDs): in a code span
                      r.code(e["reason"], 200) if e["reason"] else ""] for e in gaps[:max(top, 50)]])
        w("")
    for s in block["snapshots"]:
        if s["other_not_pulled"]:
            w(f"Not pulled in snapshot {r.code(s['snapshot'], 64)} ({_view(s['view'])}), outside the core set: "
              f"{', '.join(r.clean(x, 60) for x in s['other_not_pulled'])}. Their state is not known there.\n")
    w("### Leads\n")
    leads_ = block["leads"]
    if not leads_:
        w("No lead. That is not proof that nothing changed: see the snapshot coverage above and §12.\n")
    else:
        shown = leads_[:max(top, 50)]
        w(f"Facts to check, most important first; none of them is a finding. Showing {len(shown):,} of "
          f"{len(leads_):,}; all of them, with their record IDs, are in `config_leads.csv`.\n")
        for x in shown:
            cite = ", ".join(f"`{i[:16]}…`" for i in x["record_ids"][:3])
            L.append(f"- {'**' if x['attention'] else ''}{x['text']}{'**' if x['attention'] else ''}"
                     + (f" (record {cite})" if cite else ""))
        w("")
    act = block.get("activity") or {}
    for sv in block["state"]:
        w(f"### State at snapshot {r.code(sv['snapshot'], 64)} ({_view(sv['view'])})\n")
        tables = sv["tables"]
        older = sv.get("from_older") or []
        if older:
            w(f"Endpoints, or objects of an endpoint, that snapshot {r.code(sv['snapshot'], 64)} did not pull are "
              f"shown from the latest snapshot of this view that pulled them: "
              + "; ".join(f"{r.clean(x['what'], 60)} ({r.code(x['snapshot'], 64)})" for x in older) + ".\n")
        any_rows = False
        for title, kinds, cols in STATE_TABLES:
            group = [k for k in kinds if k in tables]
            if kinds == ("api_key",) and "api_key_detail" in tables:
                group.append("api_key_detail")
            if kinds == ("teammate",) and "teammate_detail" in tables:
                group.append("teammate_detail")
            if not group:
                continue
            any_rows = True
            snaps_ = sorted({x for k in group for x in tables[k].get("snapshots") or [tables[k]["snapshot"]]})
            parts = [f"from snapshot {', '.join(r.code(x, 64) for x in snaps_)}"] if snaps_ != [sv["snapshot"]] else []
            parts += sorted({("scopes " if k in ("api_key_detail", "teammate_detail") else "") + tables[k]["state"]
                             for k in group if tables[k].get("state") not in (None, "complete")})
            src = f" ({'; '.join(parts)})" if parts else ""
            rows = _rows_for(title, kinds, tables)
            rej = sum(tables[k].get("rejected") or 0 for k in group)
            if not rows:
                w(f"{title}{src}: " + (f"no object read; {rej:,} rejected at intake (section 1)." if rej
                                       else "none in the responses.") + "\n")
                continue
            shown = rows[:top]
            empty = [catalog.TITLES.get(k, k) for k in kinds if k in tables and not tables[k]["rows"]
                     and not tables[k].get("rejected")]
            w(f"{title}{src}. Showing {len(shown):,} of {len(rows):,}."
              + (f" None in the responses: {', '.join(empty)}." if empty and len(kinds) > 1 else "") + "\n")
            if kinds == ("api_key",) and act.get("sends_without_api_key_id"):
                w(f"{act['sends_without_api_key_id']:,} 'processed' record(s) of the activity records have no "
                  f"api_key_id, so each key's sends are a lower bound (`≥ N`), and `n/a` where none is attributed "
                  f"to it.\n")
            L += _table([c[0] for c in cols], [[_cell(row.get(f), how) if how != "plain" else (row.get(f) or "")
                                                for _, f, how in cols] for row in shown])
            w("")
        if not any_rows:
            w("No object in this snapshot.\n")
    w("### Differences between snapshots\n")
    ch = block["changes"]
    if len({s["view"] for s in block["snapshots"]}) == len(block["snapshots"]):
        w("Every view has one snapshot, so no difference can be stated. Take another snapshot later and intake it "
          "with its own --snapshot label.\n")
    elif not ch:
        w("No difference between snapshots in the endpoints pulled completely in both.\n")
    else:
        shown = ch[:max(top, 50)]
        w(f"Between each snapshot and the latest earlier snapshot of the same view in which the endpoint (or the "
          f"object, setting or teammate, for an endpoint read one request each) was complete, so a snapshot between "
          f"them that did not pull it, or pulled it in part, hides no change. A change happened between the two "
          f"collection times, as far as these snapshots show. Showing {len(shown):,} of "
          f"{len(ch):,}; all of them are in `config_changes.csv`.\n")
        L += _table(["From", "To", "View", "Object", "Change", "Field", "Old", "New", "Between (UTC)"],
                    [[r.code(c["from_snapshot"], 40), r.code(c["to_snapshot"], 40), _view(c["view"], 60),
                      _obj(c["object"] or catalog.TITLES.get(c["kind"], c["kind"])),
                      # a reason names snapshots (text given at intake): in a code span
                      c["change"] + (f" ({r.code(c['reason'], 120)})" if c.get("reason") else ""),
                      r.clean(c["field"] or "", 40), _value(c, "old"), _value(c, "new"), r.clean(c["between_utc"], 60)]
                     for c in shown])
        w("")
    return L


def _render_method(block) -> list[str]:
    return [
        "- Account configuration: each response is matched to its endpoint by the request line kept with it (never "
        "by its content, which must have that endpoint's shape). An endpoint is complete in a snapshot when its pages "
        "chain from the first to a last one (offset and limit: from offset 0 to a page shorter than the limit; a "
        "cursor: to a page without a next cursor; a limit alone: a page shorter than the limit, or 100 API keys, the "
        "most an account can have; a limit above the documented maximum counts as the maximum, and 20 IP access "
        "activity rows as possibly cut); otherwise it is possibly incomplete or incomplete, filtered when every "
        "request asked for part of the list, and not pulled without a response. An endpoint with an object "
        "rejected at intake, or with responses collected more than an hour apart under one label, is incomplete "
        "whatever its pages say. The same object twice in one "
        "snapshot is one object (the copy with the latest Date header wins where they differ). The state of each "
        "endpoint comes from the latest snapshot of the view that pulled it (per object for the endpoints read one "
        "request per object, setting or teammate). Differences are stated between "
        "each snapshot of a view and the latest earlier one, by collection time, in which the endpoint (per object, "
        "setting or teammate for those endpoints) was complete, and bounded by the two collection times; a field a "
        "list and its detail both hold is compared once. Secret and "
        "personal values are compared by hash and shown only as changed. Times: Unix seconds as UTC; Event Webhook "
        "dates as documented UTC; template and contact export times, which carry no documented zone, read as UTC "
        "(or in the zone --assume-tz names); "
        "Marketing Campaigns sender times, of undocumented unit, read as seconds (10 digits) or milliseconds (13); "
        "'time unknown' for objects without a time, and 'unparsed:' or 'implausible:' with the value as written for "
        "a time the response gives that could not be read or lies outside the plausible range. A key's sends are "
        "the 'processed' records with its api_key_id "
        "(a lower bound when some have none). Leads are facts to check, phrased by the sending window (the "
        "first to the last 'processed' event) and the 7 days before it. An address or receiver is placed against "
        "the account's domains of its own view; the parent account's also count for a subuser's view, a subuser's "
        "never for the parent account.",
    ]


# ----- tables and JSON -------------------------------------------------------------------------------------------

def _write(case, path, rows: list[dict]):
    """A CSV table; without rows, its columns and no row (never a placeholder row)."""
    r = _f()
    if rows:
        return r.write_csv(case, path, rows)
    return r.write_csv_rows(case, path, list(TABLE_COLUMNS[path.name]), [[]])


def write_tables(case, con, block, res) -> list:
    objects = [dict(o, fields=public(o["fields"])) if isinstance(o.get("fields"), dict) else o
               for o in block["objects"]]
    return [_write(case, res / "config_snapshots.csv", block["endpoints"]),
            _write(case, res / "config_objects.csv", objects),
            _write(case, res / "config_changes.csv", block["changes"]),
            _write(case, res / "config_leads.csv", block["leads"]),
            _write(case, res / "config_timeline.csv", block["timeline"])]


def strip_for_json(block) -> dict:
    js = {k: v for k, v in block.items() if k != "objects"}
    for k in ("changes", "timeline", "leads"):
        js[k] = {"total": len(block[k]), "top": block[k][:JSON_CAP]}
    js["state"] = [{"snapshot": s["snapshot"], "view": s["view"], "from_older": s.get("from_older") or [],
                    "tables": {k: {"total": t["total"], "top": [public(x) for x in t["rows"][:JSON_CAP]],
                                   **{x: t[x] for x in ("snapshot", "snapshots", "state", "dropped_not_in_list",
                                                        "rejected")
                                      if x in t}}
                               for k, t in s["tables"].items()}}
                   for s in block["state"]]
    js["objects_total"] = len(block["objects"])
    return js


# ----- the shareable report (counts and indicators only) ---------------------------------------------------------

STATES = ("complete", "possibly incomplete", "incomplete", "filtered (not the whole list)", "not pulled",
          "not available on the EU host")
PEOPLE_SHOWN = ("teammate", "teammate_pending", "subuser", "user_email", "alert", "mail_forward")
SCOPES_NOT_KNOWN = "scopes not known"
OWN = "account's domains"


def _registrable(host: str) -> str:
    from valkyrie_ir import knowledge
    return knowledge.registrable_domain(host)[0]


def _small_orgs(con):
    """The recipient organizations with fewer than SMALL_GROUP recipients, as the shareable report built them for the
    sender and link domains (vk_sh_small, made before the packs' parts); none when the case has no activity record
    with a recipient."""
    from valkyrie_ir.sendgrid.shareable import SmallOrgs
    have = con.execute("SELECT count(*) FROM duckdb_tables() WHERE temporary AND table_name = 'vk_sh_small'"
                       ).fetchone()[0]
    return SmallOrgs(r[0] for r in con.execute("SELECT DISTINCT corg FROM vk_sh_small").fetchall()) if have \
        else SmallOrgs(())


def _domain(host, small) -> str | None:
    """A receiver or sender domain as the shareable report gives it: its registrable domain, or the mask of a
    recipient organization with fewer than SMALL_GROUP recipients. An IP address stays as it is."""
    from valkyrie_ir.sendgrid.config.shown import is_ip
    if not isinstance(host, str) or not host.strip():
        return None
    h = host.strip().lower().rstrip(".")
    return h if is_ip(h) else small.mask(_registrable(h))[0]


def _labels(block) -> tuple[dict, dict]:
    """({(snapshot, view): 'snapshot N'}, {view: 'parent account' or 'subuser view N'}): the snapshot labels and the
    subuser names are text given at intake and stay out of the shareable report."""
    views, snaps = {}, {}
    for s in block["snapshots"]:
        if s["view"] not in views:
            n = sum(1 for v in views if v != PARENT) + 1
            views[s["view"]] = PARENT if s["view"] == PARENT else f"subuser view {n}"
        snaps[(s["snapshot"], s["view"])] = f"snapshot {len(snaps) + 1}"
    return snaps, views


def _key_counts(rows: list[dict]) -> dict:
    """API keys by what their scopes let them do, among the keys whose scopes are known; the others are counted as
    'scopes not known' (never as keys that can do nothing)."""
    out: dict[str, int] = {}
    for o in rows:
        caps = o["fields"].get("capabilities")
        for c in ([SCOPES_NOT_KNOWN] if caps is None else caps or ["nothing the report names"]):
            out[c] = out.get(c, 0) + 1
    return out


def shareable(con, a: dict, block, top: int):
    """Counts and indicators only: per snapshot (numbered; a subuser's view as 'subuser view N') the objects per
    endpoint, the endpoints by state, the API keys by capability and people's addresses by whether their domain is
    one of the account's; the leads per type with the times of the timestamped ones; and the indicators."""
    from valkyrie_ir.sendgrid.config import leads as L_
    from valkyrie_ir.sendgrid.config.shown import is_ip
    small = _small_orgs(con)
    snaps, views = _labels(block)
    by_snap: dict[tuple, list] = {}
    for o in block["objects"]:
        by_snap.setdefault((o["snapshot"], o["view"]), []).append(o)
    out_snaps = []
    for s in block["snapshots"]:
        sv = (s["snapshot"], s["view"])
        ends = [e for e in block["endpoints"] if (e["snapshot"], e["view"]) == sv]
        counts = {e["what"]: e["objects"] for e in ends
                  if e["objects"] is not None and e["kind"] != "reading_key_scopes"}
        states = {st: sum(1 for e in ends if e["state"] == st and (e["core"] or st != "not pulled")) for st in STATES}
        objs = by_snap.get(sv, [])
        keys_end = next((e for e in ends if e["kind"] == "api_key"), None)
        scopes_end = next((e for e in ends if e["kind"] == "api_key_detail"), None)
        details = [o for o in objs if o["kind"] == "api_key_detail"]
        listed = {o["object_key"] for o in objs if o["kind"] == "api_key"}
        without = len(listed - {o["object_key"] for o in details})
        key_counts = _key_counts(details)
        if without:   # keys of the list whose detail was not pulled
            key_counts[SCOPES_NOT_KNOWN] = key_counts.get(SCOPES_NOT_KNOWN, 0) + without
        people = {OWN: 0, "other domains": 0, "not evaluable": 0}
        for o in objs:
            if o["kind"] in PEOPLE_SHOWN and (o["fields"].get("email") or o["fields"].get("email_to")):
                v = o["fields"].get("outside_account_domains")
                people["other domains" if v else OWN if v is False else "not evaluable"] += 1
        out_snaps.append({"snapshot": snaps[sv], "view": views[s["view"]],
                          "collected_utc": s["collected_first_utc"], "objects_per_kind": counts,
                          "endpoints": states,
                          "api_keys": {"listed": keys_end["objects"] if keys_end else None,
                                       "list_state": keys_end["state"] if keys_end else "not pulled",
                                       "scopes_state": scopes_end["state"] if scopes_end else "not pulled",
                                       "by_capability": key_counts},
                          "people_addresses": people})
    lead_rows = []
    for typ, title in L_.TYPES.items():
        xs = [x for x in block["leads"] if x["type"] == typ]
        if xs:
            lead_rows.append({"type": title, "leads": len(xs), "attention": sum(1 for x in xs if x["attention"]),
                              "times_utc": sorted({x["time_utc"] for x in xs if x["time_utc"]})[:JSON_CAP]})
    # --- indicators, from the state the leads read (each view's latest pull of each endpoint)
    hooks, parses, near, also = set(), set(), set(), set()
    not_ip = set()
    for sv in block["state"]:
        for kind, into in (("event_webhook", hooks), ("parse_setting", parses)):
            for row in (sv["tables"].get(kind) or {}).get("rows", []):
                if row.get("outside_account_domains") and row.get("url_host"):
                    d = _domain(row["url_host"], small)
                    if d:
                        into.add(d)
    w = block.get("window")
    origin = None
    if (block.get("activity") or {}).get("ips_evaluable"):
        origin = {r[0] for r in con.execute("SELECT DISTINCT trim(originating_ip) FROM sg_ev "
                                            "WHERE coalesce(trim(originating_ip), '') <> ''").fetchall()}
    for sv in block["state"]:
        for row in (sv["tables"].get("ip_access_activity") or {}).get("rows", []):
            ip = row.get("ip")
            if ip is None:
                continue
            if not is_ip(ip):
                not_ip.add(ip)
                continue
            first = row.get("first_utc")
            if w and isinstance(first, str) and first[:1].isdigit() and w["lead_from_utc"] <= first <= w["last_utc"]:
                near.add(ip)
            if origin is not None and ip in origin:
                also.add(ip)
    fields_of = {(o["snapshot"], o["view"], o["kind"], o["object_key"]): o["fields"] for o in block["objects"]}
    added = set()
    for c in block["changes"]:
        if c["change"] == "added" and c["kind"] in ("authenticated_domain", "link_branding", *SENDER_KINDS):
            f = fields_of.get((c["to_snapshot"], c["view"], c["kind"], c["object_key"])) or {}
            host = f.get("domain") if c["kind"] in ("authenticated_domain", "link_branding") \
                else str(f.get("from") or "").rpartition("@")[2]
            d = _domain(host, small)
            if d:
                added.add(d)
    ind = {"webhook_receivers_outside_account_domains": sorted(hooks),
           "parse_receivers_outside_account_domains": sorted(parses),
           "access_ips_first_seen_in_or_near_window": sorted(near),
           "access_ips_also_originating": sorted(also),
           "access_values_not_ip_addresses": len(not_ip),
           "domains_added_between_snapshots": sorted(added)}
    from valkyrie_ir.sendgrid import analyze as sg_analyze
    sg_analyze.recipient_names(con).add_shown_hosts(list(hooks | parses | added))
    n_att = sum(1 for x in block["leads"] if x["attention"])
    read_first = [f"Account configuration: {len(block['snapshots']):,} snapshot(s) of {len(views):,} view(s); "
                  f"{len(block['leads']):,} lead(s), {n_att:,} of them needing attention (section 11)."]
    bad = sum(1 for e in block["endpoints"] if e["state"] in STATES[1:4])
    if bad:
        read_first.append(f"Account configuration: {bad:,} endpoint(s) are not complete in their snapshot; what they "
                          f"hold is a lower bound (section 11).")
    if block.get("failed_responses") or block.get("rejected"):
        read_first.append(f"Account configuration: {block.get('failed_responses') or 0:,} API response(s) failed and "
                          f"{block.get('rejected') or 0:,} object(s) were rejected at intake; they are not analyzed.")
    return {"snapshots": out_snaps, "leads": lead_rows, "indicators": ind,
            "window_known": block.get("window") is not None,
            "account_domains_known": bool(block.get("account_domains")), "read_first": read_first}


def _keys_text(k: dict) -> str:
    """The API keys of a snapshot for the shareable report. A key list that was pulled, is complete and holds no key
    reads 'none'; only a list that was not pulled reads 'not pulled'."""
    if k["list_state"] in ("not pulled", "not available on the EU host") and not k["by_capability"]:
        return f"API keys: {k['list_state']} (not known, never 'none')"
    if k["listed"] == 0 and not k["by_capability"]:
        return ("API keys: none (the key list is complete and holds no key)" if k["list_state"] == "complete"
                else f"API keys: none in the responses (the key list is {k['list_state']})")
    caps = "; ".join(f"{c} {n:,}" for c, n in sorted(k["by_capability"].items(), key=lambda x: (-x[1], x[0])))
    listed = f"{k['listed']:,} listed" if k["listed"] is not None else f"the list is {k['list_state']}"
    return (f"API keys ({listed}; scopes {k['scopes_state']}) by what they can do: {caps}" if caps
            else f"API keys ({listed}): their scopes are {k['scopes_state']}, so what they can do is not known")


def render_shareable(sblock, top: int, where: str) -> list[str]:
    r = _f()
    if where == "method":
        return ["- Account configuration: counted from the configuration snapshots of the case (API responses saved "
                "by the analyst). Snapshots are numbered in the order of their collection times and subuser views "
                "are numbered; the labels given at intake stay in the full report. A receiver or sender domain is "
                "given as its registrable domain. An API key counts once under each thing its scopes let it do, and "
                "under 'scopes not known' when its scopes were not pulled or the response holds none."]
    if where != "section":
        return []
    L: list[str] = ["### Snapshots", ""]
    for s in sblock["snapshots"]:
        counts = ", ".join(f"{r.clean(k, 60)} {n:,}" for k, n in s["objects_per_kind"].items()) \
            or "no endpoint with a successful response"
        e, p = s["endpoints"], s["people_addresses"]
        L.append(f"- {s['snapshot']} ({s['view']}), collected {s['collected_utc']}: {counts}. Endpoints complete "
                 f"{e['complete']:,}, possibly incomplete {e['possibly incomplete']:,}, incomplete "
                 f"{e['incomplete']:,}, filtered {e['filtered (not the whole list)']:,}, not pulled of the core set "
                 f"{e['not pulled']:,}. {_keys_text(s['api_keys'])}. E-mail addresses of people (teammates, "
                 f"invites, subusers, the account, alerts and forwarding) on the account's domains "
                 f"{p[OWN]:,}, on other domains {p['other domains']:,}, not evaluable {p['not evaluable']:,}.")
    L += ["", "### Leads", ""]
    if not sblock["leads"]:
        L += ["No lead. That is not proof that nothing changed.", ""]
    else:
        L.append("Facts the response team checks; none of them is a finding."
                 + ("" if sblock["window_known"] else " The sending window is not known, so no lead is placed by it."))
        L.append("")
        L += _table(["Leads on", "Leads", "Needing attention", "Times (UTC)"],
                    [[r.clean(x["type"], 80), r.num(x["leads"]), r.num(x["attention"]),
                      ", ".join(x["times_utc"][:10]) + (" ..." if len(x["times_utc"]) > 10 else "")]
                     for x in sblock["leads"]])
        L.append("")
    ind = sblock["indicators"]
    rows = ([["Event Webhook receiver outside the account's domains", r.defang(d)]
             for d in ind["webhook_receivers_outside_account_domains"]]
            + [["Inbound Parse receiver outside the account's domains", r.defang(d)]
               for d in ind["parse_receivers_outside_account_domains"]]
            + [["Access IP first seen in or near the sending window", r.code(i, 45)]
               for i in ind["access_ips_first_seen_in_or_near_window"]]
            + [["Access IP that is also an originating IP", r.code(i, 45)] for i in ind["access_ips_also_originating"]]
            + [["Authenticated, link branding or sender domain added between snapshots", r.defang(d)]
               for d in ind["domains_added_between_snapshots"]])
    L += ["### Indicators", ""]
    if not sblock["account_domains_known"]:
        L += ["No account domain is known, so whether a webhook or Parse receiver lies outside the account's domains "
              "is not evaluable and none is listed.", ""]
    if ind["access_values_not_ip_addresses"]:
        L += [f"{ind['access_values_not_ip_addresses']:,} access value(s) that are not IP addresses are left out.", ""]
    if rows:
        L += _table(["Indicator", "Value"], rows[:max(top, 50)])
        if len(rows) > max(top, 50):
            L += ["", f"Showing {max(top, 50):,} of {len(rows):,}; all of them are in `account_configuration.csv`."]
    else:
        L.append("None.")
    L.append("")
    return L


def write_shareable_tables(case, con, sblock, res) -> list:
    rows = []

    def row(s, what, objects=None, indicator=None, value=None):
        rows.append({"snapshot": s["snapshot"] if s else None, "view": s["view"] if s else None,
                     "collected_utc": s["collected_utc"] if s else None, "what": what, "objects": objects,
                     "indicator": indicator, "value": value})
    for s in sblock["snapshots"]:
        for what, n in s["objects_per_kind"].items():
            row(s, what, n)
        for st, n in s["endpoints"].items():
            row(s, f"endpoints {st}", n)
        k = s["api_keys"]
        row(s, f"API key list ({k['list_state']}; scopes {k['scopes_state']})", k["listed"])
        for cap, n in k["by_capability"].items():
            row(s, f"API keys: {cap}", n)
        for what, n in s["people_addresses"].items():
            row(s, f"people's e-mail addresses: {what}", n)
    for x in sblock["leads"]:
        row(None, f"leads on {x['type']}", x["leads"])
        row(None, f"leads on {x['type']} needing attention", x["attention"])
        for t in x["times_utc"]:
            row(None, f"leads on {x['type']}", None, "lead time (UTC)", t)
    for key, vals in sblock["indicators"].items():
        if isinstance(vals, list):
            for v in vals:
                row(None, None, None, key, v)
        else:
            row(None, key, vals)
    return [_write(case, res / "account_configuration.csv", rows)]


# ----- the restricted folder -----------------------------------------------------------------------------------------

def _raw_rows(con, case, kinds: tuple) -> list[tuple]:
    """(snapshot, view, kind, object key, record_id, the stored object, its expiry time, the request path) of every
    stored object of ``kinds``, in evidence and record order."""
    from valkyrie_ir.sendgrid.config import state
    from valkyrie_ir.sendgrid.config.store import has_tables
    if not has_tables(con) or not state.entries(case):
        return []
    state.build_entry_table(con, case)
    return con.execute(f"""SELECT x.snapshot, x.view, o.kind, o.object_key, o.record_id, CAST(o.raw AS VARCHAR),
                                  o.expires_utc, r.path
                           FROM sg_cfg_object o JOIN vk_cfg_entry x USING (evidence_id)
                                JOIN sg_cfg_response r USING (evidence_id, response_index)
                           WHERE o.kind IN ({', '.join(f"'{k}'" for k in kinds)})
                           ORDER BY o.evidence_id, o.ordinal""").fetchall()


def _flat(v):
    return v if not isinstance(v, (dict, list)) else json.dumps(v, ensure_ascii=False, sort_keys=True)


def restricted_files(case, con, folder) -> list:
    """The files of the restricted folder: account_people.csv (the personal data of the account's users),
    account_secrets.csv (values that act on the account or fetch recipient data) and account_senders.csv (the sender
    identities in full), read from the stored objects. A file without a row is not written."""
    r = _f()
    out = []
    base = ("snapshot", "view", "kind", "object_key", "record_id")
    people = []
    for snap, view, kind, key, rid, raw, _exp, path in _raw_rows(con, case, PEOPLE_KINDS):
        o = json.loads(raw)
        vals = [_flat(o.get(f)) for f in PEOPLE_FIELDS]
        if kind in ("teammate_subuser_access", "mail_forward") and all(v in (None, "") for v in vals[:3]):
            continue
        if any(v not in (None, "") for v in vals):
            people.append([snap, view, kind, key, rid] + vals)
    if people:
        p = case.guard_output(folder / "account_people.csv")
        out.append((r.write_csv_rows(case, p, list(base + PEOPLE_FIELDS), [people]),
                    "personal data of the account's users from configuration snapshots (teammates, invites, "
                    "subusers, the account profile and e-mail, alert and forwarding addresses)"))
    secrets = []
    for snap, view, kind, key, rid, raw, exp, path in _raw_rows(con, case, SECRET_KINDS):
        o = json.loads(raw)
        row = [snap, view, kind, key, rid]

        def add(what, value, expires=None):
            if value not in (None, ""):
                secrets.append(row + [what, value if isinstance(value, str) else json.dumps(value),
                                      expires if expires is None or isinstance(expires, str) else json.dumps(expires)])
        if kind == "teammate_pending":
            add("invite token" if o.get("token") else "invite pending_id", o.get("token") or o.get("pending_id"))
        elif kind == "contact_export":
            urls = catalog.export_urls(o)
            if urls is None:   # not a list or a text: the value as the response gives it, in one row
                add("contact export 'urls' (not a list of links)", o.get("urls"), o.get("expires_at"))
            for u in urls or []:
                add("contact export download link", u, o.get("expires_at"))
        elif kind in ("event_webhook", "parse_setting"):
            add("receiver URL", o.get("url"))
            add("OAuth client ID", o.get("oauth_client_id"))
            add("OAuth token URL", o.get("oauth_token_url"))
        elif kind == "webhook_security_policy":
            oa = o.get("oauth") if isinstance(o.get("oauth"), dict) else {}
            add("OAuth client ID", oa.get("client_id"))
            add("OAuth token URL", oa.get("token_url"))
        elif kind == "sso_integration":
            for f, what in SSO_URLS:
                add(what, o.get(f))
    if secrets:
        p = case.guard_output(folder / "account_secrets.csv")
        out.append((r.write_csv_rows(case, p, list(base + ("what", "value", "expires_as_written")), [secrets]),
                    "secrets from configuration snapshots (pending invite tokens, contact export download links "
                    "with their expiry, full Event Webhook and Inbound Parse URLs, OAuth client IDs and token URLs, "
                    "SSO URLs); anyone holding them can act on the account or fetch recipient data until they "
                    "expire, and valkyrie-ir never opens them"))
    senders = []
    for snap, view, kind, key, rid, raw, _exp, path in _raw_rows(con, case, SENDER_KINDS):
        o = json.loads(raw)
        frm = o.get("from") if isinstance(o.get("from"), dict) else {}
        rep = o.get("reply_to") if isinstance(o.get("reply_to"), dict) else {}
        flat = dict(o, from_email=o.get("from_email") or frm.get("email"),
                    from_name=o.get("from_name") or frm.get("name"),
                    reply_to=rep.get("email") if rep else o.get("reply_to"),
                    reply_to_name=o.get("reply_to_name") or rep.get("name"))
        senders.append([snap, view, kind, key, rid] + [_flat(flat.get(f)) for f in SENDER_FIELDS])
    if senders:
        p = case.guard_output(folder / "account_senders.csv")
        out.append((r.write_csv_rows(case, p, list(base + SENDER_FIELDS), [senders]),
                    "sender identities from configuration snapshots in full (verified senders, Marketing Campaigns "
                    "senders and legacy sender identities, with their nicknames, names and postal addresses)"))
    return out
