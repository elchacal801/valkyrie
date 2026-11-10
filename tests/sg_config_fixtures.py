"""Synthetic SendGrid account configuration responses for the tests.

Schema-derived from the SendGrid OpenAPI specification (twilio/sendgrid-oai fb95a935c87b: tsg_api_keys_v3.json,
tsg_scopes_v3.json, tsg_teammates_v3.json, tsg_subusers_v3.json, tsg_user_v3.json, tsg_alerts_v3.json,
tsg_mail_settings_v3.json, tsg_webhooks_v3.json, tsg_ip_access_management_v3.json, tsg_verified_senders_v3.json,
tsg_mc_senders_v3.json, tsg_lmc_senders_v3.json, tsg_domain_authentication_v3.json, tsg_link_branding_v3.json,
tsg_templates_v3.json, tsg_mc_contacts_v3.json, tsg_sso_v3.json), not a capture. Every value is invented: IP
addresses from RFC 5737, domains under .example, IDs in the documented formats. The places where the
specification's schema and examples disagree are reproduced where a test asks for them (teammates under 'results',
pending invites with 'pending_id', an API key detail without 'scopes', a template time '2020-12-12 58:26:65').

``Account`` holds the state of an invented account; ``write_snapshot`` writes, for each endpoint of the read-only
pull list in docs/sendgrid-triage.md, NAME.json with NAME.request.txt and NAME.headers.txt next to it, as the
documented curl commands do.
"""

import copy
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path

API = "https://api.sendgrid.com/v3"
READ_SCOPES = ["access_settings.activity.read", "access_settings.whitelist.read", "alerts.read", "api_keys.read",
               "mail_settings.read", "marketing.read", "sso.settings.read", "subusers.read", "teammates.read",
               "templates.read", "templates.versions.read", "user.account.read", "user.credits.read",
               "user.email.read", "user.profile.read", "user.username.read", "user.webhooks.event.settings.read",
               "user.webhooks.parse.settings.read", "whitelabel.read"]
FULL_SCOPES = ["mail.send", "api_keys.create", "api_keys.read", "api_keys.update", "api_keys.delete",
               "teammates.create", "user.webhooks.event.settings.update", "access_settings.whitelist.create",
               "suppression.delete", "user.email.update"]
# A public key in the documented format (base64 of a DER SubjectPublicKeyInfo, P-256); invented point bytes.
PUBLIC_KEY = ("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + "A" * 86 + "==")


def unix(s: str) -> int:
    return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def uid(n: int) -> str:
    return str(uuid.UUID(int=0x77d4a5da701511eda1eb0242ac120000 + n))


@dataclass
class Account:
    """The state of an invented account. Lists hold API objects as the responses give them."""
    email: str = "owner@harbor-freight-co.example"
    api_keys: list = field(default_factory=lambda: [
        {"api_key_id": "Kq3vT1aXQwS9bLm2nC4dEe", "name": "production-mailer", "scopes": ["mail.send"]},
        {"api_key_id": "Rt7yU2iOpA5sDf8gHj1kLz", "name": "dev-key", "scopes": list(FULL_SCOPES)},
        {"api_key_id": "Zx9cV4bNm6Qw2Er5Ty8uIo", "name": "valkyrie-read", "scopes": list(READ_SCOPES)}])
    teammates: list = field(default_factory=lambda: [
        {"username": "owner", "email": "owner@harbor-freight-co.example", "first_name": "Ola", "last_name": "Ownerson",
         "user_type": "owner", "is_admin": True, "phone": "+1 555 0100", "website": "", "address": "1 Quay Street",
         "address2": "", "city": "Porttown", "state": "", "zip": "00001", "country": "US",
         "scopes": ["mail.send", "teammates.create"]},
        {"username": "ops-ana", "email": "ana@harbor-freight-co.example", "first_name": "Ana", "last_name": "Opsdottir",
         "user_type": "teammate", "is_admin": False, "phone": "", "website": "", "address": "", "address2": "",
         "city": "", "state": "", "zip": "", "country": "", "scopes": ["mail.send"]}])
    pending: list = field(default_factory=list)
    subusers: list = field(default_factory=lambda: [
        {"disabled": False, "id": 12345678, "username": "harbor-marketing",
         "email": "marketing@harbor-freight-co.example", "region": "global"}])
    alerts: list = field(default_factory=lambda: [
        {"created_at": unix("2025-01-10T09:00:00Z"), "email_to": "alerts@harbor-freight-co.example", "id": 46,
         "percentage": 90, "type": "usage_limit", "updated_at": unix("2025-01-10T09:00:00Z")}])
    forward_spam: dict = field(default_factory=lambda: {"email": "", "enabled": False})
    forward_bounce: dict = field(default_factory=lambda: {"email": None, "enabled": False})
    webhooks: list = field(default_factory=lambda: [
        {"id": uid(1), "friendly_name": None, "enabled": True,
         "url": "https://events.harbor-freight-co.example/sendgrid?token=s3cr3t-hook-token",
         "processed": True, "delivered": True, "deferred": False, "dropped": True, "bounce": True, "open": True,
         "click": True, "spam_report": True, "unsubscribe": True, "group_unsubscribe": False,
         "group_resubscribe": False, "account_status_change": False, "created_date": None,
         "updated_date": "2025-03-01T10:00:00Z", "public_key": PUBLIC_KEY}])
    parse: list = field(default_factory=lambda: [
        {"url": "https://inbound.harbor-freight-co.example/parse", "hostname": "parse.harbor-freight-co.example",
         "spam_check": True, "send_raw": False}])
    allowlist: list = field(default_factory=list)
    activity: list = field(default_factory=lambda: [
        {"allowed": True, "auth_method": "Web", "first_at": unix("2025-06-01T08:00:00Z"), "ip": "198.51.100.10",
         "last_at": unix("2026-10-05T17:00:00Z"), "location": "Porttown, Example State"}])
    verified_senders: list = field(default_factory=lambda: [
        {"id": 101, "nickname": "Billing", "from_email": "billing@harbor-freight-co.example", "from_name": "Billing",
         "reply_to": "billing@harbor-freight-co.example", "reply_to_name": "Billing", "address": "1 Quay Street",
         "address2": "", "state": "", "city": "Porttown", "zip": "00001", "country": "US", "verified": True,
         "locked": False}])
    marketing_senders: list = field(default_factory=list)
    legacy_senders: list = field(default_factory=list)
    domains: list = field(default_factory=lambda: [
        {"id": 7001, "user_id": 555, "subdomain": "em123", "domain": "harbor-freight-co.example",
         "username": "owner", "ips": [], "custom_spf": False, "default": True, "legacy": False,
         "automatic_security": True, "valid": True,
         "dns": {"mail_cname": {"valid": True, "type": "cname", "host": "em123.harbor-freight-co.example",
                                "data": "u555.wl.sendgrid.net"},
                 "dkim1": {"valid": True, "type": "cname", "host": "s1._domainkey.harbor-freight-co.example",
                           "data": "s1.domainkey.u555.wl.sendgrid.net"},
                 "dkim2": {"valid": True, "type": "cname", "host": "s2._domainkey.harbor-freight-co.example",
                           "data": "s2.domainkey.u555.wl.sendgrid.net"}},
         "last_validation_attempt_at": unix("2025-02-01T12:00:00Z")}])
    links: list = field(default_factory=lambda: [
        {"id": 3001, "domain": "harbor-freight-co.example", "subdomain": "url555", "username": "owner",
         "user_id": 555, "default": True, "valid": True, "legacy": False,
         "dns": {"domain_cname": {"valid": True, "type": "cname", "host": "url555.harbor-freight-co.example",
                                  "data": "sendgrid.net"},
                 "owner_cname": {"valid": True, "type": "cname", "host": "555.harbor-freight-co.example",
                                 "data": "sendgrid.net"}}}])
    templates: list = field(default_factory=lambda: [
        {"id": uid(100), "name": "Invoice ready", "generation": "dynamic", "updated_at": "2025-04-01 10:00:00",
         "versions": [{"id": uid(101), "template_id": uid(100), "active": 1, "name": "v1",
                       "subject": "Your invoice is ready", "updated_at": "2025-04-01 10:00:00",
                       "generate_plain_content": True, "html_content": "<p>Invoice</p>",
                       "plain_content": "Invoice", "editor": "code", "thumbnail_url": "//thumbs.example/t.png"}]}])
    exports: list = field(default_factory=list)
    sso: list = field(default_factory=list)
    reading_scopes: list = field(default_factory=lambda: list(READ_SCOPES))
    profile: dict = field(default_factory=lambda: {
        "address": "1 Quay Street", "address2": "", "city": "Porttown", "company": "Harbor Freight Co",
        "country": "US", "first_name": "Ola", "last_name": "Ownerson", "phone": "+1 555 0100", "state": "",
        "website": "https://harbor-freight-co.example", "zip": "00001"})

    def clone(self) -> "Account":
        return copy.deepcopy(self)


def responses(acc: Account) -> list[tuple[str, str, object]]:
    """(file name, request URL, response body) for each request of the documented pull list."""
    out = [("scopes", f"{API}/scopes", {"scopes": acc.reading_scopes}),
           ("api_keys", f"{API}/api_keys?limit=100",
            {"result": [{"api_key_id": k["api_key_id"], "name": k["name"]} for k in acc.api_keys]})]
    for k in acc.api_keys:
        out.append(("api_key_details", f"{API}/api_keys/{k['api_key_id']}",
                    {"result": [{"scopes": k["scopes"], "api_key_id": k["api_key_id"], "name": k["name"]}]}))
    out.append(("teammates", f"{API}/teammates?limit=500&offset=0",
                {"result": [{k: v for k, v in t.items() if k != "scopes"} for t in acc.teammates[:500]]}))
    if len(acc.teammates) >= 500:
        out.append(("teammates", f"{API}/teammates?limit=500&offset=500",
                    {"result": [{k: v for k, v in t.items() if k != "scopes"} for t in acc.teammates[500:]]}))
    for t in acc.teammates:
        out.append(("teammate_details", f"{API}/teammates/{t['username']}", {**t, "scopes": t.get("scopes", [])}))
    out += [
        ("teammates_pending", f"{API}/teammates/pending", {"result": acc.pending}),
        ("subusers", f"{API}/subusers?limit=500&offset=0&include_region=true", acc.subusers),
        ("user_account", f"{API}/user/account", {"type": "paid", "reputation": 99.5}),
        ("user_profile", f"{API}/user/profile", acc.profile),
        ("user_email", f"{API}/user/email", {"email": acc.email}),
        ("user_username", f"{API}/user/username", {"username": "owner", "user_id": 555}),
        ("user_credits", f"{API}/user/credits",
         {"remain": 100000, "total": 1000000, "overage": 0, "used": 900000, "last_reset": "2026-10-01",
          "next_reset": "2026-11-01", "reset_frequency": "monthly"}),
        ("alerts", f"{API}/alerts", acc.alerts),
        ("mail_settings", f"{API}/mail_settings?limit=500&offset=0",
         {"result": [{"title": "Forward Spam", "enabled": acc.forward_spam["enabled"], "name": "forward_spam",
                      "description": "Forward spam reports."},
                     {"title": "Forward Bounce", "enabled": acc.forward_bounce["enabled"], "name": "forward_bounce",
                      "description": "Forward bounces."}]}),
        ("forward_spam", f"{API}/mail_settings/forward_spam", acc.forward_spam),
        ("forward_bounce", f"{API}/mail_settings/forward_bounce", acc.forward_bounce),
        ("event_webhooks", f"{API}/user/webhooks/event/settings/all?include=account_status_change",
         {"max_allowed": 5, "webhooks": acc.webhooks}),
        ("parse_settings", f"{API}/user/webhooks/parse/settings", {"result": acc.parse}),
        ("ip_allowlist", f"{API}/access_settings/whitelist", {"result": acc.allowlist}),
        ("ip_activity", f"{API}/access_settings/activity?limit=1000", {"result": acc.activity}),
        ("verified_senders", f"{API}/verified_senders?limit=100", {"results": acc.verified_senders}),
        ("marketing_senders", f"{API}/marketing/senders", {"results": acc.marketing_senders}),
        ("legacy_senders", f"{API}/senders", {"result": acc.legacy_senders}),
        ("domains", f"{API}/whitelabel/domains?limit=500&offset=0", acc.domains),
        ("link_branding", f"{API}/whitelabel/links?limit=500", acc.links),
        ("templates", f"{API}/templates?generations=legacy,dynamic&page_size=200",
         {"result": acc.templates, "_metadata": {"self": f"{API}/templates", "count": len(acc.templates)}}),
    ]
    for t in acc.templates:
        out.append(("template_details", f"{API}/templates/{t['id']}", t))
    out += [("contact_exports", f"{API}/marketing/contacts/exports", {"result": acc.exports, "_metadata": {}}),
            ("sso_integrations", f"{API}/sso/integrations", acc.sso)]
    return out


def headers(when: datetime, status: int = 200, reason: str = "") -> str:
    """A response header block as curl -D writes it."""
    line = f"HTTP/2 {status}" + (f" {reason}" if reason else "")
    return (f"{line}\r\nserver: nginx\r\ndate: {format_datetime(when.replace(tzinfo=timezone.utc), usegmt=True)}\r\n"
            f"content-type: application/json\r\nx-ratelimit-limit: 600\r\nx-ratelimit-remaining: 599\r\n"
            f"x-ratelimit-reset: 1791700060\r\n\r\n")


def write_response(folder: Path, name: str, url: str, body, when: datetime, status: int = 200,
                   compact: bool = False) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / f"{name}.json"
    p.write_text(json.dumps(body, separators=(",", ":")) if compact else json.dumps(body, indent=2),
                 encoding="utf-8")
    (folder / f"{name}.request.txt").write_text(f"GET {url}\n", encoding="utf-8")
    (folder / f"{name}.headers.txt").write_text(headers(when, status), encoding="utf-8")
    return p


def write_snapshot(folder: Path, acc: Account, collected: str, skip: tuple = ()) -> list[Path]:
    """The files of one snapshot of ``acc``, as the documented pull function writes them: the responses of one
    endpoint (pages, or the details of each key, teammate and template) one after the other in NAME.json, with one
    request line and one header block each. ``skip`` names files not pulled."""
    when = datetime.strptime(collected, "%Y-%m-%dT%H:%M:%SZ")
    groups: dict[str, list] = {}
    for n, u, b in responses(acc):
        if n not in skip:
            groups.setdefault(n, []).append((u, b))
    folder.mkdir(parents=True, exist_ok=True)
    out = []
    for n, items in groups.items():
        p = folder / f"{n}.json"
        p.write_text("".join(json.dumps(b, indent=2) + "\n" for _, b in items), encoding="utf-8")
        (folder / f"{n}.request.txt").write_text("".join(f"GET {u}\n" for u, _ in items), encoding="utf-8")
        (folder / f"{n}.headers.txt").write_text("".join(headers(when) for _ in items), encoding="utf-8")
        out.append(p)
    return out


def read_only(folder: Path) -> None:
    for f in folder.rglob("*"):
        if f.is_file():
            f.chmod(0o444)
