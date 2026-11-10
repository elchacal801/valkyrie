"""How configuration objects are shown in the full report: e-mail addresses of people as their domain only, URLs
masked beyond scheme, host and the first segment of the path, names and subjects with recipient names masked as
subjects are, sender addresses masked as From addresses are, and identifiers, scopes and the other short values of a
response with e-mail addresses replaced (Shown.ident). Every text of a response passes through one of the methods of
Shown. The values returned here are plain text (not yet escaped); the report escapes them."""

import hashlib
import ipaddress
import re
import secrets

from valkyrie_ir.sendgrid.config import catalog
from valkyrie_ir.sendgrid.config.intake import PARENT

ROLE = {"teammate": "<teammate>", "teammate_detail": "<teammate>", "teammate_pending": "<invite>",
        "teammate_subuser_access": "<subuser>", "subuser": "<subuser>", "user_email": "<account>",
        "alert": "<alert>", "mail_forward": "<forward>"}
# An object of these kinds named in the singular (their catalog titles are plurals).
SINGULAR = {"verified_sender": "verified sender", "marketing_sender": "Marketing Campaigns sender",
            "legacy_sender": "legacy sender identity"}
# A teammate's list row and its detail (its scopes) are joined by the report on a keyed hash of the username, so that
# two usernames shown alike ('<email>') stay apart. The key is made anew in each run; the hash is never an output.
_JOIN_KEY = secrets.token_bytes(16)
_IP = re.compile(r"[0-9A-Fa-f:.]+(/[0-9]{1,3})?")
_TOKEN = re.compile(r"[A-Za-z0-9._:/+=\-]+")
_BASE64 = re.compile(r"[A-Za-z0-9+/=_\-]+")


def join_key(key) -> str | None:
    if key is None:
        return None
    return hashlib.blake2b(str(key).encode("utf-8", "surrogatepass"), key=_JOIN_KEY, digest_size=16).hexdigest()


def is_ip(v) -> bool:
    """Whether a value is a plain IPv4 or IPv6 address, or one with a prefix length ('203.0.113.0/24')."""
    if not isinstance(v, str) or not _IP.fullmatch(v):
        return False
    try:
        ipaddress.ip_network(v, strict=False)
    except ValueError:
        return False
    return True


def _distinct(shown: dict) -> dict:
    """{value: as shown} with two values shown alike kept apart: a shown form that another value already has, or that
    another value has as it is, gets ' (2)', ' (3)' ... in the order of the values."""
    used = {v for v, s in shown.items() if s == v}
    out = {}
    for v, s in shown.items():
        if s != v:
            base, n = s, 2
            while s in used:
                s, n = f"{base} ({n})", n + 1
        used.add(s)
        out[v] = s
    return out


def intake_labels(con, values) -> dict:
    """{snapshot label or view as given at intake (--snapshot, --on-behalf-of): as every output shows it}. The text
    given at intake is shown as the report shows the other text given at intake (analyze._redact_tree with the privacy
    gate): an e-mail address in it as <email>, and a value that still holds a recipient address as ADDRESS_WITHHELD.
    Two values shown alike get ' (2)', ' (3)' ... in the order given, so that each stays one snapshot or view."""
    from valkyrie_ir.sendgrid import analyze as sg_analyze
    names = sg_analyze.recipient_names(con)
    gate = names.gate()
    raw = list(dict.fromkeys(v for v in values if isinstance(v, str)))
    return _distinct({v: sg_analyze._redact_tree(v, gate, keys=names.keys) for v in raw})


class Shown:
    """``acct_domains``: {view: the account's domains known for that view} (analysis._account_domains)."""

    def __init__(self, names, acct_domains: dict[str, set[str]] | None = None):
        self.names = names
        self.acct = acct_domains or {}

    def text(self, s) -> str | None:
        if s is None:
            return None
        return self.names.mask(str(s))[0]

    def ident(self, v):
        """An identifier, a scope or another short value of a response that is no free text (an ID, a type, a
        status, a region). A value made of letters, digits and '.', '_', '-', ':', '/', '+', '=' only is shown as it
        is (it holds no address in a form with '@', and masking recipient names in it would change identifiers that
        only happen to hold one: 'mail.send'); any other value is shown as a text is. In both, an e-mail address
        in any written form is replaced with <email> first (privacy.mask_evidence_text). A number or a constant
        stays."""
        if v is None or isinstance(v, (bool, int, float)):
            return v
        from valkyrie_ir.sendgrid import privacy
        s = privacy.mask_evidence_text(str(v))
        return s if _TOKEN.fullmatch(s.replace(privacy.EMAIL, "x")) else self.text(s)

    def key(self, v) -> str | None:
        """A verification key (base64 text) as it is; any other value as a text is shown."""
        if v is None:
            return None
        return v if isinstance(v, str) and _BASE64.fullmatch(v) else self.ident(v)

    def host(self, d) -> str | None:
        """A host or domain with recipient names masked. A value that holds '@' is no host: it is shown as a text is
        (an e-mail address in it becomes <email>)."""
        if not d:
            return d
        if "@" in str(d):
            return self.text(d)
        a, u = self.names.mask_host(str(d))
        return a if str(d).isascii() else u

    def ip(self, v) -> str | None:
        """An IP address (or one with a prefix length) as it is; any other value as a text is shown (an e-mail address
        in it becomes <email>)."""
        if v is None:
            return None
        return v if is_ip(v) else self.text(v)

    def person(self, kind: str, domain) -> str | None:
        """An address of a person (teammate, invite, subuser, account, alert, forwarding) as <role>@domain."""
        if domain is None:
            return None
        if domain == "":
            return ""
        return f"{ROLE.get(kind, '<address>')}@{self.host(domain)}"

    def sender(self, addr) -> str | None:
        """A sender address as From addresses are shown: a recipient address of the case as <recipient
        address>@domain; otherwise the local part and domain with recipient names masked."""
        from valkyrie_ir.sendgrid import privacy
        from valkyrie_ir.sendgrid.analyze import RCPT_MASK
        if not addr:
            return addr
        a = privacy.address(addr, ascii_domain=False)
        if "@" not in a:
            return self.text(addr)
        lp, _, dom = a.rpartition("@")
        if privacy.bkey(privacy.address(addr)) in self.names.bkeys:
            return f"{RCPT_MASK}@{self.host(dom)}"
        return f"{self.names.local_part(lp, fdom=dom)}@{self.host(dom)}"

    def domains(self, view=PARENT) -> set[str]:
        """The account's domains for an object of ``view``: the domains of that view, and for a subuser's view those
        of the parent account too. A subuser's domains never count for the parent account or for another subuser:
        whoever controls a subuser can authenticate a domain there."""
        own = self.acct.get(view) or set()
        return set(own) if view == PARENT else set(own) | (self.acct.get(PARENT) or set())

    def outside(self, host, view=PARENT) -> bool | None:
        """Whether a host lies outside the account's domains for an object of ``view`` (domains();
        analysis._account_domains: the authenticated domains, link branding and account e-mail domain of the first
        snapshot of a view that pulled them, never a mailbox provider's); None when no account domain is known for
        that view."""
        if not host:
            return None
        doms = self.domains(view)
        if not doms:
            return None
        h = host.lower().rstrip(".")
        return not any(h == d or h.endswith("." + d) for d in doms)


def label(kind: str, o: dict, sh: Shown) -> str:
    """A short name for an object (plain text, escaped by the report)."""
    a = o["attrs"]
    if kind in ("api_key", "api_key_detail"):
        return f"API key {sh.ident(a.get('api_key_id'))} ({sh.text(a.get('name')) or 'no name'})"
    if kind in ("teammate", "teammate_detail"):
        return f"teammate {sh.text(a.get('username'))} ({sh.person(kind, a.get('email_domain'))})"
    if kind == "teammate_pending":
        return f"teammate invite to {sh.person(kind, a.get('email_domain'))}"
    if kind == "teammate_subuser_access":
        return f"teammate {sh.text(a.get('teammate'))} access to subuser {sh.text(a.get('subuser'))}"
    if kind == "subuser":
        return f"subuser {sh.ident(a.get('id'))} ({sh.text(a.get('username'))})"
    if kind == "event_webhook":
        return f"Event Webhook {sh.ident(a.get('id'))} ({sh.host(a.get('url_host')) or 'no URL'})"
    if kind == "event_webhook_signed":
        return f"verification key of Event Webhook {sh.ident(o['key'])}"
    if kind == "webhook_security_policy":
        return f"webhook security policy {sh.ident(a.get('id'))} ({sh.text(a.get('name'))})"
    if kind == "parse_setting":
        return f"Inbound Parse for {sh.host(a.get('hostname'))} ({sh.host(a.get('url_host')) or 'no URL'})"
    if kind in ("ip_allowlist", "ip_access_activity"):
        return f"{'allowlist entry' if kind == 'ip_allowlist' else 'access from'} {sh.ip(a.get('ip'))}"
    if kind in ("verified_sender", "marketing_sender", "legacy_sender"):
        return f"{SINGULAR[kind]} {sh.ident(a.get('id'))} ({sh.sender(a.get('from_email'))})"
    if kind in ("authenticated_domain", "link_branding"):
        dom = ".".join(x for x in (a.get("subdomain"), a.get("domain")) if x)
        return f"{'authenticated domain' if kind == 'authenticated_domain' else 'link branding'} {sh.host(dom)}"
    if kind in ("template", "template_detail"):
        return f"template {sh.text(a.get('name'))} ({sh.ident(a.get('id'))})"
    if kind == "template_version":
        return (f"template version {sh.text(a.get('name'))} ({sh.ident(a.get('id'))}) of template "
                f"{sh.ident(a.get('template_id'))}")
    if kind == "contact_export":
        return f"contact export {sh.ident(a.get('id'))} ({sh.ident(a.get('export_type')) or 'type not given'})"
    if kind == "sso_integration":
        return f"SSO integration {sh.text(a.get('name'))} ({sh.ident(a.get('id'))})"
    if kind == "alert":
        return (f"alert {sh.ident(a.get('id'))} ({sh.ident(a.get('type'))}, to "
                f"{sh.person(kind, a.get('email_to_domain'))})")
    if kind == "mail_forward":
        return f"{a.get('setting')} to {sh.person(kind, a.get('email_domain')) or 'no address'}"
    if kind == "mail_setting":
        return f"mail setting {sh.text(a.get('name'))}"
    if kind == "user_email":
        return f"account e-mail {sh.person(kind, a.get('email_domain'))}"
    return catalog.TITLES.get(kind, kind)


TIME_PROBLEMS = ("unparsed", "implausible")


def time_problems(kind: str, o: dict, sh: Shown) -> dict[str, str]:
    """{time column: 'unparsed: <value as written>' or 'implausible: <value as written>'} for each time the response
    gives that could not be read, or lies outside the plausible range (catalog.times), and that no other field of the
    object gives: the analysis does not use it, and it is never shown as a time the object does not carry. The value
    is masked as a text is, and cut at 80 characters."""
    probs = o["attrs"].get("time_problems") or {}
    ep = catalog.BY_KIND.get(kind)
    if not probs or ep is None:
        return {}
    raw = o["attrs"].get("times_raw") or {}
    out: dict[str, str] = {}
    for t in ep.times:
        if t.field in probs and t.column not in out and o["times"].get(t.column) is None:
            v = sh.text("" if raw.get(t.field) is None else str(raw.get(t.field))) or ""
            out[t.column] = f"{probs[t.field]}: {v[:80]}{'…' if len(v) > 80 else ''}"
    if kind == "teammate_pending" and "expires_utc" in out and o["times"].get("first_utc") is None:
        out["first_utc"] = out["expires_utc"]   # the latest invite or resend is the expiration minus 7 days
    return out


def fields(kind: str, o: dict, sh: Shown) -> dict:
    """The fields of an object as the full report shows them (no secret, no personal detail beyond a domain): every
    text of the response through Shown.text, host, ip, person, sender, key or ident. A time the response gives that
    could not be read reads 'unparsed: <value as written>' (time_problems). Fields whose names start with '_' are
    for joining rows in the report and are never an output (report.public)."""
    a = o["attrs"]
    view = o.get("view") or PARENT
    idt = sh.ident

    def idents(v):
        return [idt(x) for x in v] if isinstance(v, list) else v
    t = {k: catalog_iso(v) for k, v in o["times"].items() if v is not None}
    for col, problem in time_problems(kind, o, sh).items():
        t.setdefault(col, problem)
    caps = catalog.capabilities(a.get("scopes"))
    if kind in ("api_key", "api_key_detail"):
        out = {"api_key_id": idt(a.get("api_key_id")), "name": sh.text(a.get("name")), "_join": join_key(o.get("key"))}
        if kind == "api_key_detail":
            out.update(scopes_count=a.get("scopes_count"), capabilities=caps, scopes=idents(a.get("scopes")))
        return out
    if kind in ("teammate", "teammate_detail"):
        out = {"username": sh.text(a.get("username")), "email": sh.person(kind, a.get("email_domain")),
               "outside_account_domains": sh.outside(a.get("email_domain"), view),
               "user_type": idt(a.get("user_type")), "is_admin": a.get("is_admin"),
               "personal_fields_filled": a.get("personal_fields"),
               "_join": join_key(o.get("key"))}   # never an output (report.public)
        if kind == "teammate_detail":
            out.update(scopes_count=a.get("scopes_count"), capabilities=caps)
        return out
    if kind == "teammate_pending":
        return {"email": sh.person(kind, a.get("email_domain")),
                "outside_account_domains": sh.outside(a.get("email_domain"), view), "is_admin": a.get("is_admin"),
                "scopes_count": a.get("scopes_count"), "capabilities": caps,
                "latest_invite_or_resend_utc": t.get("first_utc"), "expires_utc": t.get("expires_utc")}
    if kind == "teammate_subuser_access":
        return {"teammate": sh.text(a.get("teammate")), "subuser_id": idt(a.get("subuser_id")),
                "subuser": sh.text(a.get("subuser")), "permission_type": idt(a.get("permission_type")),
                "scopes_count": a.get("scopes_count"), "disabled": a.get("disabled")}
    if kind == "subuser":
        return {"id": idt(a.get("id")), "username": sh.text(a.get("username")),
                "email": sh.person(kind, a.get("email_domain")),
                "outside_account_domains": sh.outside(a.get("email_domain"), view), "region": idt(a.get("region")),
                "disabled": a.get("disabled")}
    if kind == "reading_key_scopes":
        sc = a.get("scopes") or []
        return {"scopes_count": a.get("scopes_count"), "scopes_not_ending_in_read": [idt(s) for s in sc
                                                                                    if not s.endswith(".read")],
                "capabilities": caps}
    if kind == "user_account":
        return {"type": idt(a.get("type")), "reputation": a.get("reputation")}
    if kind == "user_profile":
        return {"personal_fields_filled": a.get("personal_fields")}
    if kind == "user_email":
        return {"email": sh.person(kind, a.get("email_domain")),
                "outside_account_domains": sh.outside(a.get("email_domain"), view)}
    if kind == "user_username":
        return {"username": sh.text(a.get("username")), "user_id": idt(a.get("user_id"))}
    if kind == "user_credits":
        return {k: idt(a.get(k)) for k in ("remain", "total", "overage", "used", "last_reset", "next_reset",
                                           "reset_frequency")}
    if kind == "alert":
        return {"id": idt(a.get("id")), "type": idt(a.get("type")),
                "email_to": sh.person(kind, a.get("email_to_domain")),
                "outside_account_domains": sh.outside(a.get("email_to_domain"), view),
                "percentage": a.get("percentage"), "frequency": idt(a.get("frequency")),
                "created_utc": t.get("created_utc"), "updated_utc": t.get("updated_utc")}
    if kind == "mail_setting":
        return {"name": sh.text(a.get("name")), "title": sh.text(a.get("title")), "enabled": a.get("enabled")}
    if kind == "mail_forward":
        return {"setting": idt(a.get("setting")), "enabled": a.get("enabled"),
                "email": sh.person(kind, a.get("email_domain")),
                "outside_account_domains": sh.outside(a.get("email_domain"), view)}
    if kind == "event_webhook":
        ev = a.get("events") or {}
        return {"id": idt(a.get("id")), "friendly_name": sh.text(a.get("friendly_name")),
                "enabled": a.get("enabled"), "url": _url(a, sh), "url_host": sh.host(a.get("url_host")),
                "outside_account_domains": sh.outside(a.get("url_host"), view),
                "events_sent": [e for e in catalog.WEBHOOK_EVENTS if ev.get(e)],
                "events_not_sent": [e for e in catalog.WEBHOOK_EVENTS if ev.get(e) is False],
                "signature_key_sha256": a.get("public_key_sha256"),
                "oauth_client_id_last4": idt(a.get("oauth_client_id_last4")),
                "oauth_token_url_host": sh.host(a.get("oauth_token_url_host")),
                "legacy": a.get("legacy"),
                "created_utc": t.get("created_utc")
                or ("legacy webhook: no creation time" if a.get("legacy") else None),
                "updated_utc": t.get("updated_utc"), "signature_key": sh.key(a.get("public_key"))}
    if kind == "event_webhook_signed":
        return {"id": idt(a.get("id") or o["key"]), "signature_key_sha256": a.get("public_key_sha256"),
                "signature_key": sh.key(a.get("public_key"))}
    if kind == "webhook_security_policy":
        return {"id": idt(a.get("id")), "name": sh.text(a.get("name")), "oauth": a.get("has_oauth"),
                "signature": a.get("has_signature"), "oauth_client_id_last4": idt(a.get("oauth_client_id_last4")),
                "oauth_token_url_host": sh.host(a.get("oauth_token_url_host")),
                "signature_key_sha256": a.get("public_key_sha256")}
    if kind == "parse_setting":
        return {"hostname": sh.host(a.get("hostname")), "url": _url(a, sh), "url_host": sh.host(a.get("url_host")),
                "outside_account_domains": sh.outside(a.get("url_host"), view), "spam_check": a.get("spam_check"),
                "send_raw": a.get("send_raw")}
    if kind == "ip_allowlist":
        return {"id": idt(a.get("id")), "ip": sh.ip(a.get("ip")), "created_utc": t.get("created_utc"),
                "updated_utc": t.get("updated_utc")}
    if kind == "ip_access_activity":
        return {"ip": sh.ip(a.get("ip")), "allowed": a.get("allowed"), "auth_method": sh.text(a.get("auth_method")),
                "location": sh.text(a.get("location")), "first_utc": t.get("first_utc"),
                "last_utc": t.get("last_utc")}
    if kind in ("verified_sender", "marketing_sender", "legacy_sender"):
        out = {"id": idt(a.get("id")), "from": sh.sender(a.get("from_email")), "reply_to": sh.sender(a.get("reply_to")),
               "verified": a.get("verified"), "locked": a.get("locked")}
        if kind != "verified_sender":
            out.update(created_utc=t.get("created_utc"), updated_utc=t.get("updated_utc"))
        return out
    if kind in ("authenticated_domain", "link_branding"):
        dns = a.get("dns") or {}
        name = _distinct({k: sh.text(k) for k in dns})   # a record's name as a text is shown
        out = {"id": idt(a.get("id")), "domain": sh.host(a.get("domain")), "subdomain": sh.text(a.get("subdomain")),
               "username": sh.text(a.get("username")), "valid": a.get("valid"), "default": a.get("default"),
               "dns_records": len(dns),
               "dns_invalid": sorted(name[k] for k, v in dns.items() if v.get("valid") is False),
               "dns": {name[k]: {"type": idt(v.get("type")), "host": sh.host(v.get("host")),
                                 "data": sh.text(v.get("data")), "valid": v.get("valid")} for k, v in dns.items()}}
        if kind == "authenticated_domain":
            out.update(automatic_security=a.get("automatic_security"),
                       last_validation_attempt_utc=t.get("last_utc"))
        return out
    if kind in ("template", "template_detail"):
        return {"id": idt(a.get("id")), "name": sh.text(a.get("name")), "generation": idt(a.get("generation")),
                "versions": a.get("versions_count"), "updated_utc": t.get("updated_utc"),
                "updated_as_written": sh.text((a.get("times_raw") or {}).get("updated_at")),
                "_join": join_key(o.get("key"))}
    if kind == "template_version":
        return {"template_id": idt(a.get("template_id")), "id": idt(a.get("id")), "name": sh.text(a.get("name")),
                "subject": sh.text(a.get("subject")), "active": a.get("active"), "editor": idt(a.get("editor")),
                "updated_utc": t.get("updated_utc"), "html_length": a.get("html_content_length"),
                "html_sha256": a.get("html_content_sha256"), "plain_length": a.get("plain_content_length")}
    if kind == "contact_export":
        return {"id": idt(a.get("id")), "status": idt(a.get("status")), "export_type": idt(a.get("export_type")),
                "lists": [sh.text(x) for x in a.get("lists") or []],
                "segments": [sh.text(x) for x in a.get("segments") or []],
                "contact_count": a.get("contact_count"), "download_links": a.get("urls_count"),
                "created_utc": t.get("created_utc"), "completed_utc": t.get("last_utc"),
                "expires_utc": t.get("expires_utc")}
    if kind == "sso_integration":
        return {"id": idt(a.get("id")), "name": sh.text(a.get("name")), "enabled": a.get("enabled"),
                "completed": a.get("completed_integration"), "signin_url_host": sh.host(a.get("signin_url_host")),
                "entity_id_host": sh.host(a.get("entity_id_host")), "updated_utc": t.get("updated_utc")}
    return {}


def _url(a: dict, sh: Shown) -> str | None:
    """The masked URL with its host masked as a domain, and its path and query as a text (an e-mail address in a path
    becomes <email>, a recipient's name is masked)."""
    u = a.get("url_shown")
    host = a.get("url_host")
    if not u or not host:
        return sh.text(u) if u else u
    i = u.find(host)
    if i < 0:
        return sh.text(u)
    rest = u[i + len(host):]
    cut = min([j for j in (rest.find("?"), rest.find("#")) if j >= 0] or [len(rest)])
    return u[:i] + sh.host(host) + (sh.text(rest[:cut]) or "") + (sh.text(rest[cut:]) or "")


def catalog_iso(v):
    from valkyrie_ir.sendgrid.config.state import iso
    return iso(v)
