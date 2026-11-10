"""Leads from the configuration snapshots: facts the analyst should check, never verdicts.

Each lead names its objects and cites their record IDs. A lead phrased by the sending window
(analyze.sending_window) needs that window; without a 'processed' event it is "not known" and the leads come from
differences between snapshots and from the state alone.
"""

from valkyrie_ir.sendgrid.config import catalog
from valkyrie_ir.sendgrid.config.intake import PARENT
from valkyrie_ir.sendgrid.config.shown import Shown, time_problems
from valkyrie_ir.sendgrid.config.shown import label as _label
from valkyrie_ir.sendgrid.config.state import COMPLETE, LEAD_MARGIN, NOT_PULLED, iso

TYPES = {
    "api-key": "API keys",
    "people": "teammates, invites and subusers",
    "webhook": "Event Webhook and Parse URLs",
    "ip-access": "IP Access Management",
    "contact-export": "contact exports",
    "senders": "senders and domains",
    "account": "account e-mail, forwarding, alerts and SSO",
}
NO_ACCOUNT_DOMAINS = ("no account domain is known: no authenticated domain or link branding, and no account "
                      "e-mail outside a mailbox provider's domain, in the first snapshot that pulled them (a "
                      "subuser's domains do not count for the parent account)")
PEOPLE_KINDS = ("teammate", "teammate_detail", "teammate_pending", "subuser", "teammate_subuser_access")
SENDER_KINDS = ("verified_sender", "marketing_sender", "legacy_sender", "authenticated_domain", "link_branding")


def label(kind: str, o: dict, sh: Shown) -> str:
    """An object's short name (shown.label), with the IP of an IP Access Management entry or activity row masked as
    its field and its key are (Shown.text): the field holds whatever the response gave, which need not be an IP."""
    if kind in ("ip_allowlist", "ip_access_activity") and o["attrs"].get("ip") is not None:
        o = dict(o, attrs=dict(o["attrs"], ip=sh.text(o["attrs"]["ip"])))
    return _label(kind, o, sh)


def code(s, limit: int = 120) -> str:
    from valkyrie_ir.sendgrid.report import code as _code
    return _code(s, limit)


def defang(s) -> str:
    from valkyrie_ir.sendgrid.report import defang as _defang
    return _defang(s)


def obj(s) -> str:
    """An object's label in a code span, its dots defanged (labels hold domains)."""
    from valkyrie_ir.sendgrid.report import _DOTS, code as _code
    return _code(str(s).translate(_DOTS), 160)


def where(t, window) -> str:
    """Where an instant lies relative to the sending window."""
    if t is None:
        return "time unknown"
    if not window:
        return "sending window not known"
    lo, hi = window
    if lo <= t <= hi:
        return "in the sending window"
    if lo - LEAD_MARGIN <= t < lo:
        return "in the 7 days before the sending window"
    return "outside the sending window"


def near(w: str) -> bool:
    return w in ("in the sending window", "in the 7 days before the sending window")


def build(snaps, cur, st, diffs, window, activity, sh: Shown) -> list[dict]:
    """The leads: [{type, attention, text, kind, key, time_utc, where, snapshot, record_ids}]. State leads read
    ``cur`` (state.current: per view and kind, the latest snapshot that pulled the kind); difference leads read
    ``diffs``, one lead per object and pair of snapshots."""
    out: list[dict] = []

    def add(typ, attention, text, kind=None, key=None, t=None, snapshot=None, rids=()):
        out.append({"type": typ, "attention": attention, "text": text, "kind": kind, "key": key,
                    "time_utc": iso(t), "where": where(t, window) if t is not None else None, "snapshot": snapshot,
                    "record_ids": list(dict.fromkeys(r for r in rids if r))})

    _keys(add, cur, st, activity, sh, snaps)
    _diff_leads(add, diffs, st, sh)
    _people(add, cur, window, sh)
    _webhooks(add, cur, window, sh)
    _ip_access(add, cur, window, activity, sh)
    _exports(add, cur, window, sh)
    _senders(add, cur, window, activity, sh)
    _account(add, cur, window, sh)
    _unread_times(add, cur, sh)
    return out


def each(cur: dict, kinds) -> list[tuple[str, str, str, dict]]:
    """(view, kind, key, object) of the current state, for the kinds named."""
    out = []
    for view, entries in cur.items():
        for kind in kinds:
            e = entries.get(kind)
            for key, o in (e["objects"] if e else {}).items():
                out.append((view, kind, key, o))
    return out


def sends_text(n: int, activity: dict) -> str:
    """A key's sends: exact when every 'processed' record has an api_key_id, else a lower bound."""
    return f"{'at least ' if activity.get('unattributed') else ''}{n:,} send(s)"


def _keys(add, cur, st, activity, sh, snaps) -> None:
    sends = activity.get("keys")
    by_key = {r["key"]: r for r in sends} if sends is not None else {}
    lower = activity.get("unattributed") or 0
    for view, kind, key, o in each(cur, ("api_key_detail",)):
        caps = catalog.capabilities(o["attrs"].get("scopes")) or []
        high = [c for c in caps if c in catalog.HIGH_IMPACT]
        has_sends_lead = _bare(key) in by_key
        sending = catalog.SEND in caps and not has_sends_lead
        if not high and not sending:
            continue
        text = (f"Lead: {obj(label('api_key_detail', o, sh))} has {o['attrs'].get('scopes_count')} scope(s) that let "
                f"it: {'; '.join(caps)}.")
        if sending:
            if sends is None:
                text += f" Its sends in the activity records: {activity['keys_reason']}."
            elif lower:
                text += (f" Its sends in the activity records: not known (no 'processed' record with an api_key_id "
                         f"is its, and {lower:,} have none).")
            else:
                text += (" Its sends in the activity records: none (every 'processed' record has an api_key_id, and "
                         "none is its).")
        add("api-key", False, text + " Check whether it needs them, and revoke or restrict it.", "api_key_detail",
            key, None, o["snapshot"], [o["record_id"]])
    if sends is None:
        return
    listed: dict[str, tuple] = {}
    # (snapshot, when its key list was collected, the state of that list) for each snapshot of the parent account,
    # whether it pulled the list or not
    parent_lists: list[tuple[str, object, str]] = []
    for s in snaps:
        objs = st.get((s["snapshot"], s["view"]), {})
        for k in ("api_key", "api_key_detail"):
            for key, o in objs.get(k, {}).items():
                listed.setdefault(_bare(key), (s["snapshot"], o))
        if s["view"] == PARENT:
            c = s["kinds"].get("api_key") or {}
            when = max((x["collected_utc"] for x in s["responses"]
                        if x["kind"] == "api_key" and x["collected_utc"]), default=s["collected_last"])
            parent_lists.append((s["snapshot"], when, c.get("state") or NOT_PULLED))
    # Only the parent account's own complete list can show that a key is not one of its keys.
    complete = [(snap, when) for snap, when, state in parent_lists if state == COMPLETE]
    states = (", ".join(f"{code(snap)}: {state}" for snap, _, state in parent_lists[:5])
              + (f", and {len(parent_lists) - 5:,} more" if len(parent_lists) > 5 else "") if parent_lists
              else "the case holds no snapshot of the parent account")
    for r in sends:
        k = r["key"]
        head = (f"Lead: API key {code(k)} has {sends_text(r['sends'], activity)} ('processed' records) from "
                f"{iso(r['first']) or '?'} to {iso(r['last']) or '?'} in the activity records, but no snapshot lists "
                f"it")
        if k in listed:
            snap, o = listed[k]
            caps = catalog.capabilities(o["attrs"].get("scopes"))
            add("api-key", True, f"Lead: {obj(label(o['kind'], o, sh))} has {sends_text(r['sends'], activity)} "
                f"('processed' records) from {iso(r['first']) or '?'} to {iso(r['last']) or '?'} in the activity "
                f"records, and snapshot {code(snap)} lists it" + (f" (it can: {'; '.join(caps)})" if caps else "")
                + ". Check whether it is the abused key and that it is revoked.", o["kind"], o["key"], r["first"],
                snap, [o["record_id"]] + r["record_ids"])
        elif complete:
            add("api-key", True, f"{head}: {_unlisted_why(r, complete)} Check the subusers' keys (--on-behalf-of) "
                f"and ask SendGrid support.", "api_key", k, r["first"], None, r["record_ids"])
        else:
            # No complete list of the parent account (pulled in part, failed, or not pulled at all): the key is not
            # placed, and the lead says why.
            add("api-key", True, f"{head}, and no snapshot holds the parent account's complete key list ({states}): "
                f"it may be a key of the parent account, a key revoked or deleted before the snapshot, or a "
                f"subuser's key. Pull GET /v3/api_keys?limit=100 for the parent account and check the subusers' keys "
                f"(--on-behalf-of).", "api_key", k, r["first"], None, r["record_ids"])


def _unlisted_why(r: dict, complete: list[tuple]) -> str:
    """Why a key with sends is in no complete key list of the parent account, from when those lists were collected
    and when the key sent: a list collected after its last send (it was revoked or deleted before that snapshot),
    lists collected only before its first send (it was created after them), or a list collected between its first
    and last send (it sent before and after that snapshot without being in it)."""
    first, last = r.get("first"), r.get("last")
    after = [(s, w) for s, w in complete if w is not None and last is not None and w >= last]
    before = [(s, w) for s, w in complete if w is not None and first is not None and w < first]
    if after:
        s, w = min(after, key=lambda x: x[1])
        return (f"it was revoked or deleted before snapshot {code(s)} (collected {iso(w)}), whose parent account key "
                f"list is complete, or it is a subuser's key that was not pulled.")
    if before and len(before) == len(complete):
        s, w = max(before, key=lambda x: x[1])
        return (f"every snapshot with the parent account's complete key list was collected before its first send "
                f"(the latest, {code(s)}, at {iso(w)}), so it was created after {code(s)}, or it is a subuser's key "
                f"that was not pulled. A new snapshot shows whether the parent account holds it now.")
    if first is not None and last is not None and any(w is not None and first <= w < last for _, w in complete):
        s, w = next((s, w) for s, w in complete if w is not None and first <= w < last)
        return (f"it sent both before and after snapshot {code(s)} (collected {iso(w)}), whose parent account key "
                f"list is complete and does not hold it, so it is most likely a subuser's key that was not pulled.")
    return "it was revoked or deleted before the snapshot, or it is a subuser's key that was not pulled."


def _bare(k) -> str:
    k = str(k or "").strip()
    return k[3:] if k.startswith("SG.") else k


FAMILY = {"api_key_detail": "api_key", "teammate_detail": "teammate", "template_detail": "template"}
WEBHOOK_PARTS = {"h_url": "had its URL changed", "url_shown": "had its URL changed",
                 "h_oauth_token_url": "had its OAuth token URL changed",
                 "oauth_token_url_host": "had its OAuth token URL changed",
                 "h_oauth_client_id": "had its OAuth client ID changed",
                 "oauth_client_id_last4": "had its OAuth client ID changed"}


def _key_part(d) -> str:
    """A change of a webhook's verification key: replaced by another key when both snapshots hold one; signature
    verification turned on or off when only one of them does (turning it off deletes the key)."""
    if d["old"] and d["new"]:
        return "had its verification key replaced by another key (signature verification stayed on)"
    if d["new"]:
        return "had signature verification turned on (it has a verification key now)"
    return "had signature verification turned off (its verification key is gone)"


def _scopes_known(d) -> bool:
    """Whether both snapshots give the scopes (a response without a 'scopes' list leaves them not known: never read as
    no scopes)."""
    return d["old"] is not None and d["new"] is not None


def _widened(d) -> bool:
    return _scopes_known(d) and set(d["new"]) > set(d["old"])


def _scope_part(d) -> tuple[str, bool] | None:
    """A scope change as a lead part: widened (every old scope kept, more added: needs attention); given more scopes
    while losing others (needs attention when the added scopes let it do something it could not); narrowed (None:
    no lead for a teammate, a lead without attention for a key). None too when one snapshot does not give the scopes
    (state.differences gives that field as not comparable)."""
    if not _scopes_known(d):
        return None
    old, new = set(d["old"]), set(d["new"])
    added = new - old
    if not added:
        return None
    if _widened(d):
        return "had its scopes widened", True
    gained = [c for c in catalog.capabilities(new) or [] if c not in (catalog.capabilities(old) or [])]
    return (f"was given {len(added):,} scope(s) it did not have and lost {len(old - new):,} other(s)"
            + (f" (it can now also: {'; '.join(gained)})" if gained else ""), bool(gained))


def _enabled_part(d) -> str:
    """A change of an 'enabled' field: turned on or off only when both snapshots say which; a value missing from a
    response is not known, never 'off'."""
    old, new = d["old"], d["new"]
    if isinstance(old, bool) and isinstance(new, bool):
        return "was turned " + ("on" if new else "off")

    def say(v):
        return "true" if v is True else "false" if v is False else "not in the response (not known)"
    return f"has 'enabled' {say(old)} in the earlier snapshot and {say(new)} in the later one"


def _diff_leads(add, diffs, st, sh) -> None:
    """One lead per object and pair of snapshots, naming every change of it that is a lead (a key renamed and given
    more scopes is one lead; a list kind and its detail kind are one object)."""
    groups: dict[tuple, list] = {}
    for d in diffs:
        if d["change"] == "not comparable":
            continue
        fam = FAMILY.get(d["kind"], d["kind"])
        groups.setdefault((d["from_snapshot"], d["to_snapshot"], d["view"], fam, d["key"]), []).append(d)
    for (fs, ts, view, fam, key), ds in groups.items():
        o = None
        for sv in ((ts, view), (fs, view)):
            for k in [fam] + [k for k, f in FAMILY.items() if f == fam]:
                o = o or st.get(sv, {}).get(k, {}).get(key)
        if o is None:
            continue
        kind = o["kind"]
        between = (f"between snapshot {code(fs)} (collected {ds[0]['bound_from_utc']}) and {code(ts)} (collected "
                   f"{ds[0]['bound_to_utc']})")
        rids = [r for d in ds for r in (d["record_id_old"], d["record_id_new"])]
        name = obj(label(kind, o, sh))
        added = any(d["change"] == "added" for d in ds)
        removed = any(d["change"] == "removed" for d in ds)
        f = {d["field"]: d for d in ds if d["change"] == "changed"}
        parts: list[tuple[str, bool]] = []   # (what, needs attention)
        typ, tail = None, ""
        if fam == "api_key":
            typ = "api-key"
            if added:
                parts, tail = [("was added", True)], " Check who created it."
            elif removed:
                parts = [("was removed", False)]
            else:
                if "name" in f:
                    parts.append(("had its name changed", False))
                if "scopes" in f and _scopes_known(f["scopes"]):
                    parts.append(_scope_part(f["scopes"]) or ("had its scopes changed", False))
        elif fam in PEOPLE_KINDS:
            typ = "people"
            if added:
                parts, tail = [("was added", fam in ("teammate", "subuser", "teammate_pending"))], \
                    " Check who added it."
            elif removed:
                parts = [("was removed", False)]
            else:
                admin = (f.get("is_admin", {}).get("new") is True
                         or f.get("user_type", {}).get("new") == "admin")
                if admin:
                    parts.append(("was made an admin", True))
                if f.get("user_type", {}).get("new") == "owner":
                    parts.append(("was made the owner", True))
                if "scopes" in f and _scope_part(f["scopes"]):
                    parts.append(_scope_part(f["scopes"]))
                if "h_email_address" in f or "email_domain" in f:
                    parts.append(("had its e-mail address changed", False))
        elif fam in ("event_webhook", "parse_setting", "webhook_security_policy"):
            typ = "webhook"
            if added:
                parts = [("was added", True)]
            elif removed:
                parts = [("was removed", False)]
            else:
                for fld, what in WEBHOOK_PARTS.items():
                    if fld in f and (what, fld in ("h_url", "url_shown")) not in parts:
                        parts.append((what, fld in ("h_url", "url_shown")))
                if "public_key_sha256" in f:
                    parts.append((_key_part(f["public_key_sha256"]), False))
                if "enabled" in f:
                    parts.append((_enabled_part(f["enabled"]), False))
        elif fam == "ip_allowlist" and (added or removed):
            typ, parts = "ip-access", [("was added", True) if added else ("was removed", False)]
        elif fam in SENDER_KINDS and (added or removed):
            typ, parts = "senders", [("was added" if added else "was removed", False)]
        elif fam == "user_email" and ("h_email_address" in f or "email_domain" in f):
            # Needs attention unless the new address is on one of the account's domains (a domain the account e-mail
            # first shows in a later snapshot is not one: analysis._account_domains).
            dom = o["attrs"].get("email_domain")
            add("account", sh.outside(dom, view) is not False if dom else True, f"Lead: the account e-mail changed "
                f"{between} (now {name}). Contact export links and alerts go to it.", kind, key, None, ts, rids)
            continue
        elif fam == "mail_forward" and ({"enabled", "h_email_address", "email_domain"} & set(f)) \
                and o["attrs"].get("enabled"):
            typ, parts = "account", [("was turned on or changed", False)]
        elif fam == "contact_export" and added:
            add("contact-export", True, f"Lead: {name} appeared {between}.", kind, key,
                o["times"].get("created_utc"), ts, rids)
            continue
        elif fam == "sso_integration" and (added or removed):
            typ, parts = "account", [("was added" if added else "was removed", False)]
        if not parts:
            continue
        add(typ, any(a for _, a in parts), f"Lead: {name} {' and '.join(w for w, _ in parts)} {between}.{tail}",
            kind, key, None, ts, rids)


def _people(add, cur, window, sh) -> None:
    """Invites in or near the window; addresses outside the account's domains."""
    for view, kind, key, o in each(cur, ("teammate", "teammate_pending", "subuser")):
        dom = o["attrs"].get("email_domain")
        if kind == "teammate_pending":
            t = o["times"].get("first_utc")
            w = where(t, window)
            bad = time_problems(kind, o, sh).get("first_utc")
            when = iso(t) or (f"a time that could not be read (its expiration time is {problem_text(bad)})" if bad
                              else "an unknown time")
            add("people", near(w), f"Lead: {obj(label(kind, o, sh))} was sent or last resent at "
                f"{when} ({w}; the expiration time minus 7 days). Check who invited "
                f"it, and revoke it if it is not known.", kind, key, t, o["snapshot"], [o["record_id"]])
        out_ = sh.outside(dom, view) if dom else False
        if out_:
            add("people", False, f"Lead: {obj(label(kind, o, sh))} has an e-mail address outside the "
                f"account's domains ({defang(sh.host(dom))}). Check that the person is known.", kind, key, None,
                o["snapshot"], [o["record_id"]])
        elif out_ is None:
            add("people", False, f"Lead: {obj(label(kind, o, sh))} has an e-mail address on {defang(sh.host(dom))}; "
                f"whether that is inside the account's domains is not evaluable ({NO_ACCOUNT_DOMAINS}). Check that "
                f"the person is known.", kind, key, None, o["snapshot"], [o["record_id"]])


def _webhooks(add, cur, window, sh) -> None:
    for view, kind, key, o in each(cur, ("event_webhook", "parse_setting")):
        snap = o["snapshot"]
        a = o["attrs"]
        host = a.get("url_host")
        out_ = sh.outside(host, view)
        times = [o["times"].get(c) for c in ("created_utc", "updated_utc") if o["times"].get(c)]
        t = max(times) if times else None
        w = where(t, window) if t else None
        # When it was last changed is stated, and needs attention in or near the sending window, wherever its
        # receiver lies and whether or not that can be evaluated.
        changed = f"; last changed {iso(t)} ({w})" if t else ""
        if out_:
            add("webhook", bool(w and near(w)),
                f"Lead: {obj(label(kind, o, sh))} sends "
                f"{'events' if kind == 'event_webhook' else 'parsed mail'} "
                f"to {defang(sh.host(host))}, outside the account's domains"
                + changed + ". Legitimate receivers are often "
                "outside too: check that this one is known.", kind, key, t, snap, [o["record_id"]])
        elif out_ is None and host:
            add("webhook", bool(w and near(w)), f"Lead: {obj(label(kind, o, sh))} sends to "
                f"{defang(sh.host(host))}; whether that is inside the account's domains is not evaluable "
                f"({NO_ACCOUNT_DOMAINS}){changed}.", kind, key, t, snap, [o["record_id"]])
        elif t and near(w):
            add("webhook", True, f"Lead: {obj(label(kind, o, sh))} was last changed {iso(t)} ({w}).",
                kind, key, t, snap, [o["record_id"]])
        th = a.get("oauth_token_url_host")
        if th and sh.outside(th, view):
            add("webhook", False, f"Lead: the OAuth token URL of {obj(label(kind, o, sh))} is on "
                f"{defang(sh.host(th))}, outside the account's domains.", kind, key, None, snap,
                [o["record_id"]])


def _ip_access(add, cur, window, activity, sh) -> None:
    ips = activity.get("ips")
    for view, entries in cur.items():
        e = entries.get("ip_allowlist")
        if e and e["state"] == COMPLETE and not e["objects"]:
            add("ip-access", False, f"Lead: the IP Access Management allowlist is empty in snapshot "
                f"{code(e['snapshot'])}: any IP address may log in to the console, the API and SMTP with valid "
                f"credentials (a state, not a missing record).", "ip_allowlist", None, None, e["snapshot"])
    for view, kind, key, o in each(cur, ("ip_allowlist",)):
        times = [o["times"].get(c) for c in ("created_utc", "updated_utc") if o["times"].get(c)]
        t = max(times) if times else None
        if t and near(where(t, window)):
            add("ip-access", True, f"Lead: {obj(label('ip_allowlist', o, sh))} was added or last changed at "
                f"{iso(t)} ({where(t, window)}).", "ip_allowlist", key, t, o["snapshot"], [o["record_id"]])
    for view, kind, key, o in each(cur, ("ip_access_activity",)):
        snap = o["snapshot"]
        a = o["attrs"]
        ip = code(sh.text(a.get("ip")))
        t = o["times"].get("first_utc")
        w = where(t, window)
        if t and near(w):
            add("ip-access", False, f"Lead: the first access attempt from {ip} was at {iso(t)} ({w}; auth method "
                f"{code(sh.text(a.get('auth_method')))}, allowed: {a.get('allowed')}).",
                "ip_access_activity", key, t, snap, [o["record_id"]])
        if a.get("allowed") is False:
            add("ip-access", False, f"Lead: access attempts from {ip} were refused (first "
                f"{iso(o['times'].get('first_utc')) or '?'}, latest {iso(o['times'].get('last_utc')) or '?'}).",
                "ip_access_activity", key, t, snap, [o["record_id"]])
        if ips is not None and (a.get("ip") or "").strip() in ips:
            n, recs = ips[(a.get("ip") or "").strip()]
            if n:
                what = f"{n:,} send(s)"
            elif not activity.get("any_processed"):
                what = (f"{recs:,} record(s); its sends are not evaluable (no 'processed' record in the activity "
                        f"records)")
            else:
                what = f"{recs:,} record(s), none of them a send ('processed')"
            add("ip-access", False, f"Lead: {ip} accessed the account (first {iso(t) or '?'}) and is also the "
                f"originating IP of {what} in the activity records.", "ip_access_activity",
                key, t, snap, [o["record_id"]])


def _exports(add, cur, window, sh) -> None:
    for view, kind, key, o in each(cur, ("contact_export",)):
        snap = o["snapshot"]
        t = o["times"].get("created_utc")
        w = where(t, window)
        if t and near(w):
            add("contact-export", True, f"Lead: {obj(label('contact_export', o, sh))} was created at {iso(t)} "
                f"({w}): recipient data may have been exported. Check who requested it.", "contact_export", key,
                t, snap, [o["record_id"]])
        exp = o["times"].get("expires_utc")
        if exp and o["collected_utc"] and exp > o["collected_utc"] and (o["attrs"].get("urls_count") or 0):
            add("contact-export", False, f"Lead: the download links of {obj(label('contact_export', o, sh))} "
                f"were still valid when snapshot {code(snap)} was taken (they expire {iso(exp)}); anyone holding "
                f"them can fetch the contacts until then. The links are in the restricted folder only.",
                "contact_export", key, exp, snap, [o["record_id"]])


def _senders(add, cur, window, activity, sh) -> None:
    froms = activity.get("from_domains")
    for view, kind, key, o in each(cur, ("marketing_sender", "legacy_sender")):
        t = o["times"].get("created_utc")
        if t and near(where(t, window)):
            add("senders", False, f"Lead: {obj(label(kind, o, sh))} was created at {iso(t)} "
                f"({where(t, window)}).", kind, key, t, o["snapshot"], [o["record_id"]])
    if froms is None:
        return
    for view in cur:
        doms = {}
        for _, kind, key, o in each({view: cur[view]}, ("authenticated_domain", "link_branding")):
            d = (o["attrs"].get("domain") or "").lower()
            if d:
                doms.setdefault(d, (kind, key, o))
        for _, kind, key, o in each({view: cur[view]}, ("verified_sender", "marketing_sender", "legacy_sender")):
            d = catalog.email_domain(o["attrs"].get("from_email"))
            if d:
                doms.setdefault(d, (kind, key, o))
        for d, (kind, key, o) in sorted(doms.items()):
            n = sum(c for fd, c in froms.items() if fd == d or fd.endswith("." + d))
            if n:
                add("senders", False, f"Lead: {n:,} send(s) in the activity records use From addresses under "
                    f"{defang(sh.host(d))}, the domain of {obj(label(kind, o, sh))}: mail sent with the account's "
                    f"own sender identity or authenticated domain.", kind, key, None, o["snapshot"],
                    [o["record_id"]])


def _account(add, cur, window, sh) -> None:
    for view, kind, key, o in each(cur, ("mail_forward",)):
        dom = o["attrs"].get("email_domain")
        out_ = sh.outside(dom, view) if o["attrs"].get("enabled") and dom else False
        if out_:
            add("account", False, f"Lead: {obj(label('mail_forward', o, sh))} is on and forwards to an address "
                f"outside the account's domains ({defang(sh.host(dom))}).", "mail_forward", key, None,
                o["snapshot"], [o["record_id"]])
        elif out_ is None:
            add("account", False, f"Lead: {obj(label('mail_forward', o, sh))} is on and forwards to an address on "
                f"{defang(sh.host(dom))}; whether that is inside the account's domains is not evaluable "
                f"({NO_ACCOUNT_DOMAINS}).", "mail_forward", key, None, o["snapshot"], [o["record_id"]])
    for view, kind, key, o in each(cur, ("alert", "sso_integration")):
        times = [o["times"].get(c) for c in ("created_utc", "updated_utc") if o["times"].get(c)]
        t = max(times) if times else None
        if t and near(where(t, window)):
            add("account", False, f"Lead: {obj(label(kind, o, sh))} was created or last changed at "
                f"{iso(t)} ({where(t, window)}).", kind, key, t, o["snapshot"], [o["record_id"]])


# The times the leads read, per kind, with the lead type: a time the response gives that could not be read is a lead of
# its own, since the lead that needs it cannot be made. (A teammate invite's lead says so itself.)
TIME_LEADS = {"event_webhook": ("webhook", ("created_utc", "updated_utc")),
              "ip_allowlist": ("ip-access", ("created_utc", "updated_utc")),
              "ip_access_activity": ("ip-access", ("first_utc", "last_utc")),
              "contact_export": ("contact-export", ("created_utc", "expires_utc")),
              "marketing_sender": ("senders", ("created_utc",)),
              "legacy_sender": ("senders", ("created_utc",)),
              "alert": ("account", ("created_utc", "updated_utc")),
              "sso_integration": ("account", ("updated_utc",))}
TIME_NAMES = {"created_utc": "creation time", "updated_utc": "last change time", "first_utc": "first time",
              "last_utc": "latest time", "expires_utc": "expiration time"}


def problem_text(problem: str) -> str:
    """'unparsed: <value>' (shown.time_problems) as a lead says it: 'unparsed, as written `<value>`'."""
    what, _, raw = problem.partition(": ")
    return f"{what}, as written {code(raw, 90)}"


def _unread_times(add, cur, sh) -> None:
    """A lead for each object whose time a lead needs is in the response but could not be read, or lies outside the
    plausible range: where it lies relative to the sending window is not known, never read as no time."""
    for view, kind, key, o in each(cur, tuple(TIME_LEADS)):
        typ, cols = TIME_LEADS[kind]
        bad = {c: p for c, p in time_problems(kind, o, sh).items() if c in cols}
        if not bad:
            continue
        it, lies = ("it", "lies") if len(bad) == 1 else ("they", "lie")
        add(typ, False, f"Lead: the {' and the '.join(f'{TIME_NAMES[c]} ({problem_text(p)})' for c, p in bad.items())}"
            f" of {obj(label(kind, o, sh))} could not be used, so whether {it} {lies} in or near the sending window "
            f"is not known and the timeline leaves {'it' if it == 'it' else 'them'} out. Check the value in the "
            f"response.", kind, key, None, o["snapshot"], [o["record_id"]])
