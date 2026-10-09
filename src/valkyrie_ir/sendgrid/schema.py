"""Canonical SendGrid event fields and the export column names that map to them.

Column names follow SendGrid's support article on the Email Activity CSV export (processed, message_id, event,
api_key_id, recv_message_id, credential_id, subject, from, email, asm_group_id, template_id, originating_ip, reason,
outbound_ip, outbound_ip_type, mx, attempt, url) plus spellings seen in the Email Logs API and the Event Webhook. The
article was read through search excerpts only (see docs/research/2026-10/sendgrid-evidence.md), so matching is by
normalised name and any column can be mapped explicitly with ``--map``.
"""

import re

# canonical field -> accepted column names, in order of preference (normalised: lower case, non-alphanumerics -> _)
ALIASES: dict[str, tuple[str, ...]] = {
    "ts": ("processed", "timestamp", "event_timestamp", "processed_at", "event_time", "time"),
    "event": ("event", "event_type", "event_name"),
    "message_id": ("message_id", "sg_message_id", "msg_id"),
    "recv_message_id": ("recv_message_id", "recv_msgid", "x_message_id"),
    "api_key_id": ("api_key_id", "apikeyid", "api_key"),
    "credential_id": ("credential_id",),
    "email": ("email", "to_email", "recipient", "to", "rcpt_to"),
    "from_addr": ("from", "from_email", "from_address", "sender"),
    "subject": ("subject",),
    "originating_ip": ("originating_ip", "client_ip", "source_ip"),
    "outbound_ip": ("outbound_ip",),
    "outbound_ip_type": ("outbound_ip_type",),
    "reason": ("reason", "response"),
    "url": ("url",),
    "mx": ("mx", "mx_server"),
    "attempt": ("attempt",),
    "asm_group_id": ("asm_group_id",),
    "template_id": ("template_id",),
    "category": ("category", "categories"),
    "subuser": ("subuser", "username", "user"),
    "user_agent": ("useragent", "user_agent"),
}

# Fields whose values are personal data of third parties (recipients). Reports show counts and domains only.
PII_FIELDS = {"email"}

# Attacker-controllable free text: always escaped and length-limited in reports, never interpreted.
UNTRUSTED_FIELDS = {"subject", "from_addr", "reason", "url", "category", "user_agent"}

# Documented caps on exports, used to flag truncation (re-verify; see the research note).
ACTIVITY_CSV_CAP = 1_000_000

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def normalise(name: str) -> str:
    return _NON_ALNUM.sub("_", name.strip().lower()).strip("_")


def map_columns(columns: list[str], overrides: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    """Map export columns to canonical fields.

    ``overrides`` maps an export column name (exact) to a canonical field, or to ``-`` to leave it unmapped.
    Returns (canonical -> column, column -> note) where the notes explain each decision.
    """
    notes: dict[str, str] = {}
    mapping: dict[str, str] = {}
    unknown = [c for c in overrides if c not in columns]
    if unknown:
        raise ValueError(f"--map names columns that are not in the file: {unknown}; columns are {columns}")
    bad = [f for f in overrides.values() if f != "-" and f not in ALIASES]
    if bad:
        raise ValueError(f"--map targets unknown fields {bad}; valid fields are {sorted(ALIASES)}")
    for col, field in overrides.items():
        if field == "-":
            notes[col] = "left unmapped by --map"
            continue
        if field in mapping:
            raise ValueError(f"--map assigns field {field!r} twice")
        mapping[field] = col
        notes[col] = f"mapped to {field} by --map"
    norm = {}
    for c in columns:
        norm.setdefault(normalise(c), c)
    for field, names in ALIASES.items():
        if field in mapping:
            continue
        for n in names:
            col = norm.get(n)
            if col is not None and col not in notes:
                mapping[field] = col
                notes[col] = f"mapped to {field}"
                break
    for c in columns:
        notes.setdefault(c, "not mapped (kept verbatim in raw)")
    return mapping, notes
