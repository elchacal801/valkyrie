"""Canonical SendGrid event fields and the export column names that map to them.

Column names follow SendGrid's support article on the Email Activity CSV export (processed, message_id, event,
api_key_id, recv_message_id, credential_id, subject, from, email, asm_group_id, template_id, originating_ip, reason,
outbound_ip, outbound_ip_type, mx, attempt, url) plus spellings seen in the Email Logs API and the Event Webhook (see
docs/reference/sendgrid-evidence-sources.md). The column list is taken from excerpts of that article, not a full copy,
so matching is by normalized name and any column can be mapped explicitly with ``--map``.
"""

import re

# canonical field -> accepted column names, in order of preference (normalized: lower case, non-alphanumerics -> _)
ALIASES: dict[str, tuple[str, ...]] = {
    "ts": ("processed", "timestamp", "event_timestamp", "processed_at", "event_time", "time"),
    "event": ("event", "event_type", "event_name"),
    "message_id": ("message_id", "sg_message_id", "msg_id"),
    "recv_message_id": ("recv_message_id", "recv_msgid", "x_message_id"),
    "api_key_id": ("api_key_id", "apikeyid", "api_key"),
    "credential_id": ("credential_id",),
    # 'Recipient Email', 'recipient email' and 'RECIPIENT_EMAIL' all normalize to recipient_email.
    "email": ("email", "to_email", "recipient", "to", "rcpt_to", "recipient_email", "email_address", "to_address",
              "recipient_address", "to_email_address", "recipient_email_address", "rcpt"),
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

# Documented caps on exports, used to flag truncation (see docs/reference/sendgrid-evidence-sources.md; check against
# SendGrid's current documentation).
ACTIVITY_CSV_CAP = 1_000_000

# Fields the analysis depends on; a missing one makes whole sections "not evaluable".
KEY_FIELDS = ("event", "message_id", "email", "originating_ip", "api_key_id")

_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_LOOKS_LIKE_DATA = (
    (re.compile(r"[@＠]"), "contains an e-mail address"),
    (re.compile(r"^\s*\d{1,3}(\.\d{1,3}){3}\s*$"), "is an IPv4 address"),
    (re.compile(r"^\s*[0-9a-fA-F:]*:[0-9a-fA-F:]+\s*$"), "is an IPv6 address"),
    (re.compile(r"^\s*\d{9,14}(\.\d+)?\s*$"), "is a number such as a timestamp"),
    (re.compile(r"^\s*\d{4}-\d{2}-\d{2}"), "starts with a date"),
)


def data_reason(cell: str) -> str:
    """Why a header cell or key name looks like a value rather than a name ('contains an e-mail address', 'is an
    IPv4 address', ...), or '' when it does not."""
    for rx, why in _LOOKS_LIKE_DATA:
        if rx.search(cell):
            return why
    return ""


def normalize(name: str) -> str:
    return _NON_ALNUM.sub("_", name.strip().lower()).strip("_")


def shown_name(name: str, limit: int = 100) -> str:
    """A column or key name from the evidence as a message or a report shows it: unchanged when every character is
    printable, otherwise as a quoted string with backslash escapes (control and format characters such as ESC or a
    bidirectional override, line breaks and tabs), so that a name cannot change what a terminal or a Markdown reader
    shows; cut at ``limit`` characters."""
    s = name if name.isprintable() else repr(name)
    return s if len(s) <= limit else s[:limit] + "…"


def header_problems(header: list[str]) -> list[str]:
    """Reasons the first line looks like a data record rather than a header (values are not echoed)."""
    from valkyrie_ir.sendgrid import privacy
    out = []
    for i, cell in enumerate(header):
        why = privacy.key_data_reason(cell)   # the patterns above, and an address in any other written form
        if why:
            out.append(f"column {i + 1} {why}")
    return out


def map_columns(columns: list[str], overrides: dict[str, str]):
    """Map export columns to canonical fields by position.

    ``overrides`` maps an export column name (exact) to a canonical field, or to ``-`` to leave it unmapped.
    Returns (canonical -> (column, index), column -> note, duplicated names). When a name occurs more than once,
    its first occurrence is used and the duplicates are reported.
    """
    notes: dict[str, str] = {}
    mapping: dict[str, tuple[str, int]] = {}
    first: dict[str, int] = {}
    for i, c in enumerate(columns):
        first.setdefault(c, i)
    counts: dict[str, int] = {}
    for c in columns:
        counts[c] = counts.get(c, 0) + 1
    duplicates = sorted(c for c, n in counts.items() if n > 1)
    norm_seen: dict[str, str] = {}
    for c in columns:
        if overrides.get(c) == "-":   # a column left out with --map is not "the first" of two
            continue
        n = normalize(c)
        if not n:   # a name without an ASCII letter or digit normalizes to nothing: it repeats no other name
            continue
        if n in norm_seen and norm_seen[n] != c:
            duplicates.append(f"{norm_seen[n]} / {c}")
        norm_seen.setdefault(n, c)
    unknown = [c for c in overrides if c not in first]
    if unknown:
        raise ValueError(f"--map names columns that are not in the file: {unknown}")
    bad = [f for f in overrides.values() if f != "-" and f not in ALIASES]
    if bad:
        raise ValueError(f"--map targets unknown fields {bad}; valid fields are {sorted(ALIASES)}")
    for col, field in overrides.items():
        if field == "-":
            notes[col] = "left unmapped by --map"
            continue
        if field in mapping:
            raise ValueError(f"--map assigns field {field!r} twice")
        mapping[field] = (col, first[col])
        notes[col] = f"mapped to {field} by --map"
    norm = {}
    for c in columns:
        if c not in notes:   # a column that --map names (or leaves out) does not hide another with the same name
            norm.setdefault(normalize(c), c)
    for field, names in ALIASES.items():
        if field in mapping:
            continue
        for n in names:
            col = norm.get(n)
            if col is not None:
                mapping[field] = (col, first[col])
                notes[col] = f"mapped to {field}"
                break
    for c in columns:
        notes.setdefault(c, "not mapped (kept verbatim in raw)")
    return mapping, notes, duplicates
