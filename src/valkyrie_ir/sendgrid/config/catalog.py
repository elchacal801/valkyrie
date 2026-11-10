"""The account configuration endpoints valkyrie-ir reads, and what it reads from each object.

Every endpoint is a GET request of the SendGrid v3 API, named here by its path template. For each it says where the
objects are in the response (``container``), which field identifies an object, how the list is paged, which query
parameters return part of the list, which fields are times and how they are read, and which values the analysis reads
(``attrs``). Request and response shapes follow SendGrid's OpenAPI specification (twilio/sendgrid-oai); where the
specification's schema and its examples disagree, both shapes are read.

``attrs`` holds what the reports compare and show: identifiers, names, flags, hosts and domains. A secret or a personal
value (a full URL, an OAuth client ID, an e-mail address, an invite token) is kept in ``attrs`` only as a SHA-256
(fields named ``h_...``), so that a change of it can be stated without the value; a URL is also kept masked (its
scheme, host and the first segment of its path when that reads as a word, with user info, the rest of the path, query
values and fragment replaced: ``mask_url``, at most 2,000 characters). The store keeps every response verbatim in
``raw``; the restricted folder of ``sendgrid recipients --include-personal-data`` is the only output that reads it.
"""

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

EXPIRY_AHEAD = timedelta(days=400)  # an expiry time (invite, contact export link) may lie after the intake
INVITE_VALID = timedelta(days=7)    # a teammate invite expires 7 days after it was sent or last resent
MAX_API_KEYS = 100                  # the most API keys an account can have
ACTIVITY_SHOWN = 20                 # IP Access Management activity: the documented default page
MAX_URL_SHOWN = 2000
HOSTS = {"api.sendgrid.com": "global", "api.eu.sendgrid.com": "eu"}
MAIL_FORWARDS = ("forward_spam", "forward_bounce")
WEBHOOK_EVENTS = ("processed", "delivered", "deferred", "dropped", "bounce", "open", "click", "spam_report",
                  "unsubscribe", "group_unsubscribe", "group_resubscribe", "account_status_change")
PERSONAL_FIELDS = ("first_name", "last_name", "phone", "address", "address2", "city", "state", "zip", "country",
                   "company", "website")
# Time bases: how the times of a kind are read.
UNKNOWN = "time unknown"
UNIX = "Unix seconds (UTC)"
DOC_UTC = "documented as UTC"
AS_UTC = "no zone documented: read as UTC"
ISO_ZONED = "the zone written with the time"
UNIT = "unit not documented"
# Paths whose responses hold recipient addresses: never read.
_SUPPRESSION = re.compile(r"/v3/(suppression(/|$)|asm/suppressions(/|$)|asm/groups/[^/]+/suppressions(/|$))")


# ----- values ---------------------------------------------------------------------------------------------------

def _str(v) -> str | None:
    """An identifier as text: a string as it is, a whole number without a fraction; None for anything else."""
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, str):
        return v
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float) and v == int(v):
        return str(int(v))
    return None


def _text(v) -> str | None:
    return v if isinstance(v, str) else _str(v)


def _bool(v) -> bool | None:
    return v if isinstance(v, bool) else None


def h(v) -> str | None:
    """SHA-256 of a secret or personal value, by which it is compared; None for no value."""
    if v is None or v == "":
        return None
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()


def email_domain(addr) -> str | None:
    """The domain of an e-mail address, in lower case and without a final dot; None when the value has none."""
    if not isinstance(addr, str) or "@" not in addr:
        return None
    d = addr.rsplit("@", 1)[1].strip().strip(">").strip().lower().rstrip(".")
    return d or None


def _split(u):
    try:
        p = urlsplit(u.strip())
        return p, p.hostname
    except ValueError:
        return None, None


def url_host(u) -> str | None:
    """The host of a URL, in lower case; None for a value without one."""
    if not isinstance(u, str) or not u.strip():
        return None
    p, host = _split(u)
    if host is None and p is not None and "://" not in u:
        p, host = _split("//" + u.strip())
    return host.lower().rstrip(".") if host else None


_WORD = r"(?:[a-z]+|[A-Z]+|[A-Z][a-z]+|[a-z]+(?:[A-Z][a-z]+)+)[0-9]{0,3}|[0-9]{1,3}"
_PARAM_NAME = re.compile(rf"(?:{_WORD})(?:[_\-.\[\]]+(?:{_WORD}))*[\]]?")
MASKED = "<masked>"


def _query_shown(q: str) -> str:
    """A query with its values masked. A parameter's name is kept when it has a value and reads as a name (words
    and short numbers joined by '_', '-', '.', '[' or ']'); any other part is masked whole."""
    parts = []
    for part in q.split("&"):
        name, eq, _value = part.partition("=")
        if eq and 1 <= len(name) <= 32 and _PARAM_NAME.fullmatch(name):
            parts.append(f"{name}={MASKED}")
        else:
            parts.append(MASKED)
    return "&".join(parts)


_SEGMENT = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[_\-.][A-Za-z0-9]+)*")
MAX_SEGMENT = 24


def _path_shown(path: str) -> str:
    """A URL path with everything after its first segment masked: receivers carry tokens in their paths
    ('/services/T000/B000/SECRET', '/hook/key=...;sig=...'). The first segment is kept when it reads as a word (letters
    and digits joined by '_', '-' or '.', starting with a letter, at most MAX_SEGMENT characters, no more than 4
    digits); otherwise it is masked too."""
    if path in ("", "/"):
        return path
    lead = "/" if path.startswith("/") else ""
    first, sep, rest = path[len(lead):].partition("/")
    word = bool(_SEGMENT.fullmatch(first)) and len(first) <= MAX_SEGMENT and sum(c.isdigit() for c in first) <= 4
    out = lead + (first if word else MASKED)
    if sep and rest:
        out += "/" + MASKED
    elif sep:
        out += "/"
    return out


def mask_url(u) -> str | None:
    """A URL as the reports show it: scheme, host and the first segment of the path (_path_shown), with user info, the
    rest of the path, query values and fragment as '<masked>'. A value that does not read as a URL with a host is
    masked whole."""
    if not isinstance(u, str) or not u.strip():
        return None
    p, host = _split(u)
    if p is None or not host:
        return MASKED
    try:
        port = f":{p.port}" if p.port is not None else ""
    except ValueError:
        port = ""
    out = (f"{p.scheme}://" if p.scheme else "//") + (f"{MASKED}@" if "@" in p.netloc else "") + host.lower() + port
    out += _path_shown(p.path)
    if p.query:
        out += "?" + _query_shown(p.query)
    if p.fragment:
        out += "#" + MASKED
    return out[:MAX_URL_SHOWN]


def key_sha256(public_key) -> str | None:
    """SHA-256 of a verification key: of the bytes its base64 text decodes to, else of the text as written."""
    if not isinstance(public_key, str) or not public_key.strip():
        return None
    text = public_key.strip()
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        data = text.encode("utf-8", "surrogatepass")
    return hashlib.sha256(data).hexdigest()


def _scopes(v) -> list[str] | None:
    """A 'scopes' list as sorted distinct names; None when the response gives no list."""
    if not isinstance(v, list):
        return None
    return sorted({x for x in v if isinstance(x, str)})


def _with_scopes(sc: list[str] | None) -> dict:
    return {"scopes": sc, "scopes_count": len(sc) if sc is not None else None, "scopes_in_response": sc is not None}


def _personal(o: dict) -> list[str]:
    return [f for f in PERSONAL_FIELDS if o.get(f) not in (None, "")]


# ----- what scopes let a key or a teammate do ---------------------------------------------------------------------

SEND = "send mail"
_WRITE = ("create", "update", "delete", "write")
# (capability, scope prefixes; a scope counts when it starts with one and ends in a write action)
_CAPABILITIES = (
    ("create, change or delete API keys", ("api_keys.",)),
    ("add or change teammates", ("teammates.",)),
    ("add or change subusers", ("subusers.",)),
    ("add, change or delete webhooks or Parse", ("user.webhooks.",)),
    ("change IP access", ("access_settings.",)),
    ("delete suppressions", ("suppression.", "asm.")),
    ("change the account e-mail", ("user.email.",)),
    ("change the account profile, username or password", ("user.profile.", "user.username.", "user.password.",
                                                         "user.account.")),
    ("change SSO settings or SSO users", ("sso.",)),
    ("change senders, authenticated domains or link branding", ("whitelabel.", "senders.", "sender_verification",
                                                               "verified_senders.", "marketing.senders.")),
    ("change mail settings", ("mail_settings.",)),
    ("change templates", ("templates.",)),
    ("change alerts", ("alerts.",)),
)
HIGH_IMPACT = tuple(c for c, _ in _CAPABILITIES if c not in ("change templates", "change alerts"))


def capabilities(scopes) -> list[str] | None:
    """What a list of scopes lets its holder do, as capability names; None when the scopes are not known. Scopes
    that only read give no capability. For suppressions only a delete counts."""
    if scopes is None:
        return None
    out = []
    names = [s.lower() for s in scopes if isinstance(s, str)]
    if any(s == "mail.send" or s.startswith("mail.send.") for s in names):
        out.append(SEND)
    for cap, prefixes in _CAPABILITIES:
        actions = ("delete",) if cap == "delete suppressions" else _WRITE
        if any(s.startswith(prefixes) and s.rsplit(".", 1)[-1] in actions for s in names):
            out.append(cap)
    return out


# ----- times ------------------------------------------------------------------------------------------------------

_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?"
                  r"\s*(Z|z|UTC|GMT|[+-]\d{2}(?::?\d{2})?)?")


def read_iso(v) -> tuple[datetime | None, bool | None]:
    """(the instant as naive UTC, whether the text names its zone) of an ISO 8601 time; (None, None) when the value
    does not read as one. A time without a zone is returned as written. The text is read by this function alone
    (any number of fractional digits up to 9, 'Z', '+00:00', '+0000' or '+00'), so the result does not depend on the
    Python version."""
    if not isinstance(v, str):
        return None, None
    m = _ISO.fullmatch(v.strip())
    if not m:
        return None, None
    y, mo, d, hh, mi, ss, frac, zone = m.groups()
    micro = int((frac or "0").ljust(6, "0")[:6])
    try:
        dt = datetime(int(y), int(mo), int(d), int(hh), int(mi), int(ss or 0), micro)
    except ValueError:
        return None, None
    if zone is None:
        return dt, False
    if zone.upper() in ("Z", "UTC", "GMT"):
        off = timedelta(0)
    else:
        digits = zone[1:].replace(":", "")
        hours, minutes = int(digits[:2]), int(digits[2:] or 0)
        if hours > 23 or minutes > 59:
            return None, None
        off = timedelta(hours=hours, minutes=minutes) * (-1 if zone[0] == "-" else 1)
    try:
        return dt.replace(tzinfo=timezone(off)).astimezone(timezone.utc).replace(tzinfo=None), True
    except (ValueError, OverflowError):
        return None, None


def read_unix(v) -> tuple[datetime | None, str | None]:
    """(the instant as naive UTC, 's' or 'ms') of a Unix time: a whole number of 13 digits is read as milliseconds,
    any other as seconds; (None, None) for a value that is no whole number or that no date can hold."""
    if isinstance(v, bool):
        return None, None
    if isinstance(v, str) and re.fullmatch(r"-?\d{1,18}", v.strip()):
        v = int(v.strip())
    if isinstance(v, float) and v == int(v) and abs(v) < 1e18:
        v = int(v)
    if not isinstance(v, int):
        return None, None
    unit = "ms" if len(str(abs(v))) == 13 else "s"
    try:
        return datetime(1970, 1, 1) + timedelta(seconds=v / 1000 if unit == "ms" else v), unit
    except (OverflowError, ValueError):
        return None, None


@dataclass(frozen=True)
class TimeField:
    field: str        # the response field
    column: str       # created_utc, updated_utc, first_utc, last_utc, expires_utc
    fmt: str          # unix | iso | unit (an integer of undocumented unit)


@dataclass(frozen=True)
class Endpoint:
    kind: str
    template: str                     # path template, '{name}' for a path parameter
    title: str                        # what it holds, for the report
    container: str                    # 'object', 'array', or 'list:<key>[|<key>]' (a list under one of the keys)
    identity: str                     # the field that identifies an object ('' for a singleton)
    paging: str = "none"              # none | limit | offset | after_subuser_id | lastSeenID | next
    times: tuple[TimeField, ...] = ()
    basis: str = UNKNOWN
    core: bool = False                # in the core set: "not pulled" when a snapshot lacks it
    detail: bool = False              # one object per request (membership is not compared between snapshots)
    us_only: bool = False             # documented on api.sendgrid.com only
    default_limit: int | None = None  # documented default of 'limit' (or page_size)
    max_limit: int | None = None      # documented maximum of 'limit' (or page_size)
    params: tuple[str, ...] = ()
    filters: tuple[str, ...] = ()     # query parameters that return part of the list
    expect: tuple[str, ...] = ()      # an object response must hold one of these keys
    subuser_core: bool = False        # in the core set of a subuser's view
    like: tuple[str, ...] = ()        # an element of the list must hold one of these fields (misfit)
    attrs: object = field(default=None, compare=False)


# ----- what is read from each object ------------------------------------------------------------------------------

def _a_reading(o, ctx):
    return _with_scopes(_scopes(o.get("scopes")))


def _a_api_key(o, ctx):
    return {"api_key_id": _str(o.get("api_key_id")), "name": _str(o.get("name"))}


def _a_api_key_detail(o, ctx):
    return {**_a_api_key(o, ctx), **_with_scopes(_scopes(o.get("scopes")))}


def _a_teammate(o, ctx):
    return {"username": _text(o.get("username")), "email_domain": email_domain(o.get("email")),
            "h_email_address": h(o.get("email")), "user_type": _text(o.get("user_type")),
            "is_admin": _bool(o.get("is_admin")), "personal_fields": _personal(o)}


def _a_teammate_detail(o, ctx):
    return {**_a_teammate(o, ctx), **_with_scopes(_scopes(o.get("scopes")))}


def invite_secret(o: dict):
    """What identifies a pending invite: its 'token' (the schema), else its 'pending_id' (the examples)."""
    for f in ("token", "pending_id"):
        if o.get(f) not in (None, "") and not isinstance(o.get(f), (dict, list, bool)):
            return _str(o[f])
    return None


def _a_pending(o, ctx):
    return {"email_domain": email_domain(o.get("email")), "h_email_address": h(o.get("email")),
            "is_admin": _bool(o.get("is_admin")), **_with_scopes(_scopes(o.get("scopes")))}


def _a_subuser_access(o, ctx):
    return {"teammate": ctx.get("username"), "subuser_id": _str(o.get("id")), "subuser": _text(o.get("username")),
            "email_domain": email_domain(o.get("email")), "h_email_address": h(o.get("email")),
            "permission_type": _text(o.get("permission_type")), "disabled": _bool(o.get("disabled")),
            **_with_scopes(_scopes(o.get("scopes")))}


def _a_subuser(o, ctx):
    return {"id": _str(o.get("id")), "username": _text(o.get("username")),
            "email_domain": email_domain(o.get("email")), "h_email_address": h(o.get("email")),
            "region": _text(o.get("region")), "disabled": _bool(o.get("disabled"))}


def _a_user_account(o, ctx):
    return {"type": _text(o.get("type")), "reputation": o.get("reputation")
            if isinstance(o.get("reputation"), (int, float)) and not isinstance(o.get("reputation"), bool) else None}


def _a_user_profile(o, ctx):
    return {"personal_fields": _personal(o), "h_profile": h({k: o.get(k) for k in sorted(o)})}


def _a_user_email(o, ctx):
    return {"email_domain": email_domain(o.get("email")), "h_email_address": h(o.get("email"))}


def _a_user_username(o, ctx):
    return {"username": _text(o.get("username")), "user_id": _str(o.get("user_id"))}


def _a_user_credits(o, ctx):
    return {k: o.get(k) if not isinstance(o.get(k), (dict, list)) else None
            for k in ("remain", "total", "overage", "used", "last_reset", "next_reset", "reset_frequency")}


def _a_alert(o, ctx):
    return {"id": _str(o.get("id")), "type": _text(o.get("type")), "email_to_domain": email_domain(o.get("email_to")),
            "h_email_to_address": h(o.get("email_to")),
            "percentage": o.get("percentage") if isinstance(o.get("percentage"), (int, float)) else None,
            "frequency": _text(o.get("frequency"))}


def _a_mail_setting(o, ctx):
    return {"name": _text(o.get("name")), "title": _text(o.get("title")), "enabled": _bool(o.get("enabled"))}


def _a_mail_forward(o, ctx):
    return {"setting": ctx.get("setting"), "enabled": _bool(o.get("enabled")),
            "email_domain": email_domain(o.get("email")), "h_email_address": h(o.get("email"))}


def _oauth(client_id, token_url) -> dict:
    cid = _str(client_id)
    return {"oauth_client_id_last4": cid[-4:] if cid else None, "h_oauth_client_id": h(cid),
            "oauth_token_url_host": url_host(token_url), "h_oauth_token_url": h(token_url)}


def _a_event_webhook(o, ctx):
    key = o.get("public_key") if isinstance(o.get("public_key"), str) and o.get("public_key").strip() else None
    return {"id": _str(o.get("id")), "friendly_name": _text(o.get("friendly_name")), "enabled": _bool(o.get("enabled")),
            "url_shown": mask_url(o.get("url")), "url_host": url_host(o.get("url")), "h_url": h(o.get("url")),
            "events": {e: _bool(o.get(e)) for e in WEBHOOK_EVENTS if e in o},
            "public_key": key, "public_key_sha256": key_sha256(key),
            **_oauth(o.get("oauth_client_id"), o.get("oauth_token_url")),
            # a webhook whose created_date is null is the account's legacy webhook (its oldest)
            "legacy": "created_date" in o and o["created_date"] is None}


def _a_webhook_signed(o, ctx):
    key = o.get("public_key") if isinstance(o.get("public_key"), str) and o.get("public_key").strip() else None
    return {"id": ctx.get("id") or _str(o.get("id")), "public_key": key, "public_key_sha256": key_sha256(key)}


def _a_security_policy(o, ctx):
    oa = o.get("oauth") if isinstance(o.get("oauth"), dict) else {}
    sig = o.get("signature") if isinstance(o.get("signature"), dict) else {}
    key = sig.get("public_key") if isinstance(sig.get("public_key"), str) and sig.get("public_key").strip() else None
    return {"id": _str(o.get("id")), "name": _text(o.get("name")), "has_oauth": bool(oa), "has_signature": bool(sig),
            **_oauth(oa.get("client_id"), oa.get("token_url")), "public_key": key,
            "public_key_sha256": key_sha256(key)}


def _a_parse(o, ctx):
    return {"hostname": _text(o.get("hostname")), "url_shown": mask_url(o.get("url")),
            "url_host": url_host(o.get("url")), "h_url": h(o.get("url")), "spam_check": _bool(o.get("spam_check")),
            "send_raw": _bool(o.get("send_raw"))}


def _a_ip_allowlist(o, ctx):
    return {"id": _str(o.get("id")), "ip": _text(o.get("ip"))}


def _a_ip_activity(o, ctx):
    return {"ip": _text(o.get("ip")), "allowed": _bool(o.get("allowed")), "auth_method": _text(o.get("auth_method")),
            "location": _text(o.get("location"))}


def _addr(v):
    """A sender's address: a string (verified senders), or the 'email' of an object (Marketing Campaigns)."""
    if isinstance(v, dict):
        v = v.get("email")
    return v if isinstance(v, str) and v.strip() else None


def _a_sender(o, ctx):
    frm = _addr(o.get("from_email")) or _addr(o.get("from"))
    ver = o.get("verified")
    if isinstance(ver, dict):
        ver = ver.get("status")
    personal = {k: o.get(k) for k in sorted(o) if k not in ("id", "verified", "locked", "created_at", "updated_at")}
    return {"id": _str(o.get("id")), "from_email": frm, "reply_to": _addr(o.get("reply_to")),
            "verified": _bool(ver), "locked": _bool(o.get("locked")), "h_identity": h(personal)}


def _dns(o) -> dict:
    out = {}
    dns = o.get("dns") if isinstance(o.get("dns"), dict) else {}
    for name, rec in dns.items():
        if isinstance(rec, dict):
            out[name] = {"type": _text(rec.get("type")), "host": _text(rec.get("host")),
                         "data": _text(rec.get("data")), "valid": _bool(rec.get("valid"))}
    return out


def _a_domain(o, ctx):
    return {"id": _str(o.get("id")), "domain": (_text(o.get("domain")) or "").lower().rstrip(".") or None,
            "subdomain": _text(o.get("subdomain")), "username": _text(o.get("username")),
            "valid": _bool(o.get("valid")), "default": _bool(o.get("default")), "legacy": _bool(o.get("legacy")),
            "automatic_security": _bool(o.get("automatic_security")), "custom_spf": _bool(o.get("custom_spf")),
            "dns": _dns(o)}


def _a_link(o, ctx):
    return {"id": _str(o.get("id")), "domain": (_text(o.get("domain")) or "").lower().rstrip(".") or None,
            "subdomain": _text(o.get("subdomain")), "username": _text(o.get("username")),
            "valid": _bool(o.get("valid")), "default": _bool(o.get("default")), "legacy": _bool(o.get("legacy")),
            "dns": _dns(o)}


def _a_template(o, ctx):
    vs = o.get("versions")
    return {"id": _str(o.get("id")), "name": _text(o.get("name")), "generation": _text(o.get("generation")),
            "versions_count": len(vs) if isinstance(vs, list) else None}


def _a_template_version(o, ctx):
    def length(f):
        return len(o[f]) if isinstance(o.get(f), str) else None
    html = o.get("html_content")
    active = o.get("active")
    return {"template_id": ctx.get("template_id") or _str(o.get("template_id")), "id": _str(o.get("id")),
            "name": _text(o.get("name")), "subject": _text(o.get("subject")),
            "active": active if isinstance(active, (int, bool)) else None, "editor": _text(o.get("editor")),
            "html_content_length": length("html_content"),
            "html_content_sha256": h(html) if isinstance(html, str) else None,
            "plain_content_length": length("plain_content")}


def _names(v) -> list[str]:
    """The names of an export's lists or segments ([{'ID', 'Name'}] in the specification)."""
    out = []
    for x in v if isinstance(v, list) else []:
        if isinstance(x, dict):
            n = x.get("Name") if x.get("Name") is not None else x.get("name")
            n = n if n is not None else (x.get("ID") if x.get("ID") is not None else x.get("id"))
            if _text(n) is not None:
                out.append(_text(n))
        elif _text(x) is not None:
            out.append(_text(x))
    return out


def export_urls(o: dict) -> list | None:
    """The download links of a contact export: its 'urls' list; one link for a text; no link for none; None for
    any other value (the number of links is then not known)."""
    v = o.get("urls")
    if isinstance(v, list):
        return v
    if v is None or v == "":
        return []
    return [v] if isinstance(v, str) else None


def _a_export(o, ctx):
    urls = export_urls(o)
    count = o.get("contact_count")
    return {"id": _str(o.get("id")), "status": _text(o.get("status")), "export_type": _text(o.get("export_type")),
            "lists": _names(o.get("lists")), "segments": _names(o.get("segments")),
            "contact_count": count if isinstance(count, int) and not isinstance(count, bool) else None,
            "urls_count": len(urls) if urls is not None else None,
            "h_urls": h(o.get("urls")) if urls is None else h(urls) if urls else None,
            "message": _text(o.get("message"))}


def _a_sso(o, ctx):
    out = {"id": _str(o.get("id")), "name": _text(o.get("name")), "enabled": _bool(o.get("enabled")),
           "completed_integration": _bool(o.get("completed_integration"))}
    for f in ("signin_url", "signout_url", "entity_id", "single_signon_url", "audience_url"):
        out[f"{f}_host"] = url_host(o.get(f))
        out[f"h_{f}"] = h(o.get(f))
    return out


def _unix(*pairs) -> tuple[TimeField, ...]:
    return tuple(TimeField(f, c, "unix") for f, c in pairs)


def _iso(*pairs) -> tuple[TimeField, ...]:
    return tuple(TimeField(f, c, "iso") for f, c in pairs)


_CREATED_UPDATED = (("created_at", "created_utc"), ("updated_at", "updated_utc"))
# Fields by which an element of a list is told from the element of another endpoint's list (``like``): the documented
# fields of the object other than the ones many kinds share ('id', 'name', 'username', 'created_at', 'updated_at').
_TEAMMATE_FIELDS = ("email", "first_name", "last_name", "user_type", "is_admin")
_SENDER_FIELDS = ("nickname", "from_email", "from", "from_name", "reply_to", "reply_to_name", "verified", "locked")
_DOMAIN_FIELDS = ("domain", "subdomain", "dns")
ENDPOINTS = (
    Endpoint("reading_key_scopes", "/v3/scopes", "scopes of the reading key", "object", "", expect=("scopes",),
             attrs=_a_reading),
    Endpoint("api_key", "/v3/api_keys", "API keys", "list:result", "api_key_id", paging="limit", core=True,
             subuser_core=True, like=("api_key_id",), attrs=_a_api_key),
    Endpoint("api_key_detail", "/v3/api_keys/{api_key_id}", "API key scopes", "list:result or object", "api_key_id",
             core=True, subuser_core=True, detail=True, params=("api_key_id",), expect=("api_key_id", "scopes", "name"),
             like=("api_key_id", "scopes"), attrs=_a_api_key_detail),
    Endpoint("teammate", "/v3/teammates", "teammates", "list:result|results", "username", paging="offset", core=True,
             default_limit=500, max_limit=500, like=_TEAMMATE_FIELDS, attrs=_a_teammate),
    Endpoint("teammate_pending", "/v3/teammates/pending", "pending teammate invites", "list:result|results", "",
             times=_unix(("expiration_date", "expires_utc")), basis=UNIX, core=True,
             like=("token", "pending_id", "expiration_date", "email", "scopes", "is_admin"), attrs=_a_pending),
    Endpoint("teammate_detail", "/v3/teammates/{username}", "teammate scopes", "object", "username", detail=True,
             params=("username",), expect=("username", "scopes", "email"), attrs=_a_teammate_detail),
    Endpoint("teammate_subuser_access", "/v3/teammates/{username}/subuser_access", "teammates' subuser access",
             "list:subuser_access", "id", paging="after_subuser_id", default_limit=100,
             params=("username",), filters=("username",), attrs=_a_subuser_access),
    Endpoint("subuser", "/v3/subusers", "subusers", "array", "id", paging="offset", core=True,
             filters=("username", "region"), like=("email", "disabled", "region"), attrs=_a_subuser),
    Endpoint("user_account", "/v3/user/account", "account type and reputation", "object", "",
             expect=("type", "reputation"), attrs=_a_user_account),
    Endpoint("user_profile", "/v3/user/profile", "account profile", "object", "", expect=PERSONAL_FIELDS,
             attrs=_a_user_profile),
    Endpoint("user_email", "/v3/user/email", "account e-mail", "object", "", core=True, subuser_core=True,
             expect=("email",), attrs=_a_user_email),
    Endpoint("user_username", "/v3/user/username", "account username", "object", "", expect=("username", "user_id"),
             attrs=_a_user_username),
    Endpoint("user_credits", "/v3/user/credits", "credits", "object", "",
             expect=("remain", "total", "used", "overage", "reset_frequency"), attrs=_a_user_credits),
    Endpoint("alert", "/v3/alerts", "alerts", "array", "id", times=_unix(*_CREATED_UPDATED), basis=UNIX,
             like=("type", "email_to", "frequency", "percentage"), attrs=_a_alert),
    Endpoint("mail_setting", "/v3/mail_settings", "mail settings", "list:result", "name", paging="offset",
             like=("title", "enabled", "description"), attrs=_a_mail_setting),
    Endpoint("mail_forward", "/v3/mail_settings/{setting}", "spam and bounce forwarding", "object", "",
             params=("setting",), expect=("enabled", "email"), attrs=_a_mail_forward),
    Endpoint("event_webhook", "/v3/user/webhooks/event/settings/all", "Event Webhooks", "list:webhooks", "id",
             times=_iso(("created_date", "created_utc"), ("updated_date", "updated_utc")), basis=DOC_UTC, core=True,
             subuser_core=True, attrs=_a_event_webhook),
    # The verification key of one webhook; without an ID in the path, of the account's oldest webhook.
    Endpoint("event_webhook_signed", "/v3/user/webhooks/event/settings/signed", "Event Webhook verification keys",
             "object", "", expect=("public_key", "id"), attrs=_a_webhook_signed),
    Endpoint("event_webhook_signed", "/v3/user/webhooks/event/settings/signed/{id}",
             "Event Webhook verification keys", "object", "", params=("id",), expect=("public_key", "id"),
             attrs=_a_webhook_signed),
    Endpoint("webhook_security_policy", "/v3/user/webhooks/security/policies", "webhook security policies",
             "list:policies", "id", attrs=_a_security_policy),
    Endpoint("parse_setting", "/v3/user/webhooks/parse/settings", "Inbound Parse settings", "list:result", "hostname",
             core=True, subuser_core=True, like=("hostname", "spam_check", "send_raw"), attrs=_a_parse),
    Endpoint("ip_allowlist", "/v3/access_settings/whitelist", "IP Access Management allowlist", "list:result", "id",
             times=_unix(*_CREATED_UPDATED), basis=UNIX, core=True, like=("ip",), attrs=_a_ip_allowlist),
    Endpoint("ip_access_activity", "/v3/access_settings/activity", "IP Access Management activity", "list:result",
             "ip", paging="limit", times=_unix(("first_at", "first_utc"), ("last_at", "last_utc")), basis=UNIX,
             core=True, default_limit=ACTIVITY_SHOWN,
             like=("allowed", "auth_method", "first_at", "last_at", "location"), attrs=_a_ip_activity),
    Endpoint("verified_sender", "/v3/verified_senders", "verified senders", "list:results|result", "id",
             paging="lastSeenID", core=True, subuser_core=True, filters=("id",), like=_SENDER_FIELDS, attrs=_a_sender),
    Endpoint("marketing_sender", "/v3/marketing/senders", "Marketing Campaigns senders",
             "list:results|result or array", "id",
             times=(TimeField("created_at", "created_utc", "unit"), TimeField("updated_at", "updated_utc", "unit")),
             basis=UNIT, core=True, us_only=True, like=_SENDER_FIELDS, attrs=_a_sender),
    Endpoint("legacy_sender", "/v3/senders", "legacy sender identities", "list:result|results or array", "id",
             times=_unix(*_CREATED_UPDATED), basis=UNIX, core=True, us_only=True, like=_SENDER_FIELDS, attrs=_a_sender),
    Endpoint("authenticated_domain", "/v3/whitelabel/domains", "authenticated domains", "array", "id",
             paging="offset", times=_unix(("last_validation_attempt_at", "last_utc")), basis=UNIX, core=True,
             subuser_core=True, filters=("username", "domain", "exclude_subusers"), like=_DOMAIN_FIELDS,
             attrs=_a_domain),
    Endpoint("link_branding", "/v3/whitelabel/links", "link branding", "array", "id", paging="limit", core=True,
             subuser_core=True, like=_DOMAIN_FIELDS, attrs=_a_link),
    Endpoint("template", "/v3/templates", "templates", "list:result|templates", "id", paging="next",
             times=_iso(("updated_at", "updated_utc")), basis=AS_UTC, core=True, subuser_core=True, max_limit=200,
             filters=("generations",), like=("generation", "versions"), attrs=_a_template),
    Endpoint("template_detail", "/v3/templates/{template_id}", "template details", "object", "id",
             times=_iso(("updated_at", "updated_utc")), basis=AS_UTC, detail=True, params=("template_id",),
             expect=("id", "name", "versions", "generation"), attrs=_a_template),
    Endpoint("contact_export", "/v3/marketing/contacts/exports", "contact export jobs", "list:result", "id",
             paging="next",
             times=_iso(("created_at", "created_utc"), ("updated_at", "updated_utc"), ("completed_at", "last_utc"),
                        ("expires_at", "expires_utc")), basis=AS_UTC, core=True, us_only=True,
             like=("status", "urls", "export_type", "created_at", "completed_at", "expires_at", "lists", "segments",
                   "contact_count", "user_id"), attrs=_a_export),
    Endpoint("sso_integration", "/v3/sso/integrations", "SSO integrations", "array", "id",
             times=_unix(("last_updated", "updated_utc")), basis=UNIX,
             like=("signin_url", "signout_url", "entity_id", "completed_integration", "single_signon_url",
                   "audience_url", "last_updated"), attrs=_a_sso),
)
# The versions of a template are objects of their own (in the template list and in a template's detail); no request
# returns them alone.
TEMPLATE_VERSION = Endpoint("template_version", "/v3/templates", "template versions", "array", "id",
                            times=_iso(("updated_at", "updated_utc")), basis=AS_UTC, attrs=_a_template_version)
BY_KIND = {**{e.kind: e for e in reversed(ENDPOINTS)}, TEMPLATE_VERSION.kind: TEMPLATE_VERSION}
TITLES = {k: e.title for k, e in BY_KIND.items()}
CORE = frozenset(e.kind for e in ENDPOINTS if e.core)
SUBUSER_CORE = frozenset(e.kind for e in ENDPOINTS if e.subuser_core)


def _pattern(template: str):
    return re.compile("".join("(?P<%s>[^/]+)" % p[1:-1] if p.startswith("{") else re.escape(p)
                              for p in re.split(r"(\{[a-z_]+\})", template)))


# Endpoints without a path parameter are matched first: '/v3/teammates/pending' is not the teammate 'pending'.
_PATTERNS = [(_pattern(e.template), e) for e in sorted(ENDPOINTS, key=lambda e: len(e.params))]


def normal_path(path: str) -> str:
    return path.rstrip("/") or "/"


def match(path: str) -> tuple[Endpoint | None, dict]:
    """(the endpoint a request path belongs to, its path parameters); (None, {}) for a path that is not read."""
    from urllib.parse import unquote
    p = normal_path(path or "")
    for rx, ep in _PATTERNS:
        m = rx.fullmatch(p)
        if not m:
            continue
        params = {k: unquote(v) for k, v in m.groupdict().items()}
        if ep.kind == "mail_forward" and params.get("setting") not in MAIL_FORWARDS:
            continue
        return ep, params
    return None, {}


def suppression(path: str) -> bool:
    """Whether a request path returns a suppression list (recipient addresses), which is never read."""
    return bool(_SUPPRESSION.match(normal_path(path or "")))


def filters(ep: Endpoint, query: dict) -> dict:
    """The query parameters of a request that make it return part of the list: {parameter: value}. A template list
    is whole only when it names both generations (the documented default is 'legacy' only); a page requested with a
    page token carries the filter of the request its token came from, which state.completeness follows."""
    out = {}
    for f in ep.filters:
        v = query.get(f)
        if v is None or str(v).strip() == "" or f == "generations":
            continue
        if f == "region" and str(v).strip().lower() == "all":
            continue
        if f == "exclude_subusers" and str(v).strip().lower() != "true":
            continue
        out[f] = str(v)
    if "generations" in ep.filters:
        given = query.get("generations")
        names = {x.strip().lower() for x in str(given or "").split(",") if x.strip()}
        if given is not None and not {"legacy", "dynamic"} <= names:
            out["generations"] = str(given)
        elif given is None and not query.get("page_token"):
            out["generations"] = "legacy (the documented default)"
    return out


# ----- objects ----------------------------------------------------------------------------------------------------

class Shape(ValueError):
    """A response that does not have its endpoint's shape."""


def _kind_of(v) -> str:
    return ("a JSON object" if isinstance(v, dict) else "a JSON array" if isinstance(v, list)
            else "a JSON string" if isinstance(v, str) else "a JSON number or constant")


def elements(ep: Endpoint, body) -> tuple[list[tuple[str, object]], str | None, str | None]:
    """([(JSON pointer below the response, element)], the key the list is under or None, a note or None) of a
    response of ``ep``. The elements are returned as they are: one that is no object is rejected by intake. Raises
    Shape when the response does not have the endpoint's shape."""
    alts = ep.container.split(" or ")
    keys = [k for a in alts if a.startswith("list:") for k in a[5:].split("|")]
    if isinstance(body, dict):
        for k in keys:
            if isinstance(body.get(k), list):
                note = (f"the list is under '{k}', not the documented '{keys[0]}' (read all the same)"
                        if k != keys[0] else None)
                return [(f"/{k}/{i}", x) for i, x in enumerate(body[k])], k, note
        if "object" in alts:
            if ep.expect and not any(k in body for k in ep.expect):
                raise Shape(f"is a JSON object with none of the keys of GET {ep.template} "
                            f"({', '.join(ep.expect[:6])})")
            return [("", body)], None, None
        raise Shape(f"is a JSON object without the list GET {ep.template} returns (under "
                    f"{' or '.join(repr(k) for k in keys) if keys else 'no key: it returns an array'})")
    if isinstance(body, list):
        if "array" in alts:
            return [(f"/{i}", x) for i, x in enumerate(body)], None, None
        raise Shape(f"is a JSON array, but GET {ep.template} returns a JSON object"
                    + (f" with a list under {' or '.join(repr(k) for k in keys)}" if keys else ""))
    raise Shape(f"is {_kind_of(body)}, not a response of GET {ep.template}")


def misfit(ep: Endpoint, obj: dict) -> str | None:
    """Why an element of a list is not an object of ``ep`` (it holds none of the fields that tell the endpoint's
    objects from another endpoint's: a response kept under the wrong request line), or None. Only the elements of a
    list are checked; an object response is checked by ``expect`` (elements)."""
    if not ep.like or any(k in obj for k in ep.like):
        return None
    return f"none of the fields of {ep.title} ({', '.join(ep.like[:6])})"


# The detail kinds whose request names one object: (path parameter, the field of the object it must equal).
NAMED = {"api_key_detail": ("api_key_id", "api_key_id"), "teammate_detail": ("username", "username"),
          "template_detail": ("template_id", "id"), "event_webhook_signed": ("id", "id")}


def other_object(ep: Endpoint, obj: dict, params: dict) -> bool:
    """Whether the response of a request for one object (a key, a teammate, a template, a webhook's verification
    key) holds another object than the path names. Compared without regard to case or surrounding white space; an
    object that does not give the field is not judged."""
    name = NAMED.get(ep.kind)
    if name is None or params.get(name[0]) is None:
        return False
    got = _str(obj.get(name[1]))
    if got is None or got == "":
        return False
    return got.strip().casefold() != str(params[name[0]]).strip().casefold()


def object_key(ep: Endpoint, obj: dict, attrs: dict, params: dict) -> str | None:
    """What identifies an object within its kind; None when the response does not give it."""
    if ep.kind == "teammate_pending":
        secret = invite_secret(obj)
        if secret is not None:
            return "invite " + h(secret)[:16]
        return None
    if ep.kind == "teammate_subuser_access":
        sid = _str(obj.get("id"))
        return f"{params.get('username')}/{sid}" if sid else None
    if ep.kind == "mail_forward":
        return params.get("setting")
    if ep.kind == "event_webhook_signed":
        return params.get("id") or _str(obj.get("id")) or "(oldest webhook)"
    if ep.kind == "template_version":
        vid = _str(obj.get("id"))
        return f"{attrs.get('template_id')}/{vid}" if vid else None
    if not ep.identity:
        return ep.kind
    v = _str(obj.get(ep.identity))   # a text or a whole number; None for anything else (a number with a fraction)
    if v is None or v == "":
        return None
    return v.lower() if ep.kind == "parse_setting" else v


def times(ep: Endpoint, obj: dict, bounds, tz: str | None = None) -> tuple[dict, str, dict]:
    """({column: UTC instant or None}, time basis, {field: problem}) of an object. A value that does not parse is
    'unparsed', one outside ``bounds`` (the plausible range) 'implausible'; neither is used. ``tz`` (--assume-tz): the
    zone a time without one is read in, for the kinds whose zone is not documented (else UTC)."""
    cols: dict[str, datetime | None] = {}
    problems: dict[str, str] = {}
    zoned: list[bool] = []
    units: list[str] = []
    read = 0
    for t in ep.times:
        v = obj.get(t.field)
        if v is None or v == "":
            continue
        if t.fmt == "iso":
            dt, z = read_iso(v)
            if dt is not None:
                zoned.append(bool(z))
                if not z and tz and ep.basis == AS_UTC:
                    from zoneinfo import ZoneInfo
                    dt = dt.replace(tzinfo=ZoneInfo(tz)).astimezone(timezone.utc).replace(tzinfo=None)
        else:
            dt, unit = read_unix(v)
            if unit:
                units.append(unit)
        if dt is None:
            problems[t.field] = "unparsed"
            continue
        hi = bounds[1] + EXPIRY_AHEAD if bounds and t.column == "expires_utc" else bounds[1] if bounds else None
        if bounds and not bounds[0] <= dt < hi:
            problems[t.field] = "implausible"
            continue
        cols[t.column] = dt
        read += 1
    if ep.kind == "teammate_pending" and "expires_utc" in cols:
        cols["first_utc"] = cols["expires_utc"] - INVITE_VALID   # the latest invite or resend
    if not ep.times or not (read or problems):
        basis = UNKNOWN
    elif ep.basis == AS_UTC and zoned and all(zoned):
        basis = ISO_ZONED
    elif ep.basis == AS_UTC and tz:
        basis = f"read in {tz} (--assume-tz; zone not documented)"
    elif ep.basis == UNIT:
        basis = UNIT + (": read as milliseconds" if "ms" in units else ": read as seconds")
    elif ep.basis == UNIX and "ms" in units:
        basis = UNIX + " (milliseconds read)"
    else:
        basis = ep.basis
    return cols, basis, problems


def _time_text(v) -> str | None:
    if v is None or isinstance(v, str):
        return v
    return json.dumps(v, ensure_ascii=False, sort_keys=True)


def derive(ep: Endpoint, obj: dict, params: dict, bounds, parent_id: str | None = None,
           tz: str | None = None) -> dict:
    """Everything stored for one object, read from the object alone (plus the path parameters of its request and,
    for a template version, its template's ID): object_key (None when the identity field is missing), attrs, the
    time columns and the time basis. Used by intake and again by 'verify' on the stored canonical record."""
    ctx = dict(params)
    if parent_id is not None:
        ctx["template_id"] = parent_id
    attrs = ep.attrs(obj, ctx)
    cols, basis, problems = times(ep, obj, bounds, tz)
    raw_times = {t.field: _time_text(obj.get(t.field)) for t in ep.times if t.field in obj}
    if raw_times:
        attrs["times_raw"] = raw_times
    if problems:
        attrs["time_problems"] = problems
    return {"object_key": object_key(ep, obj, attrs, params), "attrs": attrs, "times": cols, "basis": basis}
