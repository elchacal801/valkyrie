"""The analyst's statements about a Microsoft 365 case (``m365 declare``, design section 7): what each statement
says, how it is recorded in case.json ``declarations``, the statements in force, and the comparison of each with
what the case's evidence states.

``declarations`` is a list of declarations in the order they were made, each {``declared_utc``, ``basis``
("stated by analyst, not reproduced"), ``statements`` ({key: value}), and ``note`` when one was given}. A later
statement of a key replaces an earlier one in force (``current``); every earlier one stays in the list. A statement
that the evidence contradicts is kept, and both are shown (``conflicts``); a statement is compared only with
evidence that states the same fact, and one that no evidence states is "not compared", never "consistent".

Every value is untrusted text from the command line: each is checked against its form (a tenant ID is a GUID, the
choices are fixed lists, times are ISO 8601 placed in UTC), and a note is kept as given and escaped wherever it is
shown. Pure Python, no DuckDB.
"""

import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone

BASIS = "stated by analyst, not reproduced"
CLOUDS = ("commercial", "gcc", "gcc-high", "dod", "21vianet")
ENTRA_EDITIONS = ("free", "p1", "p2", "unknown")
AUDIT_PLANS = ("standard", "premium", "unknown")
# key: (option, what it states)
KEYS = {
    "tenant_id": ("--tenant-id", "the tenant ID"),
    "cloud": ("--cloud", "the cloud"),
    "entra_edition": ("--entra-edition", "the Entra ID edition"),
    "audit": ("--audit", "Audit (Standard) or (Premium)"),
    "auditing_on_since": ("--auditing-on-since", "when auditing was turned on"),
    "incident_start": ("--incident-start", "the start of the incident window"),
    "remediated_utc": ("--remediated-utc", "the remediation time, the end of the incident window"),
}
TIME_KEYS = ("auditing_on_since", "incident_start", "remediated_utc")
MAX_NOTE = 2000
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_DECLARED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z")


class DeclarationError(ValueError):
    """A statement whose value does not have the form of its key."""


def check(key: str, value: str) -> str:
    """The value of a statement as recorded: a tenant ID in lower case, a choice as given, a time as
    YYYY-MM-DDTHH:MM:SSZ. Raises DeclarationError naming the option, never echoing more than a short escaped
    excerpt of the value."""
    option = KEYS[key][0]
    if not isinstance(value, str):
        raise DeclarationError(f"{option}: not a text value")
    shown = repr(value[:40]) + ("..." if len(value) > 40 else "")
    if key == "tenant_id":
        if not _GUID.fullmatch(value):
            raise DeclarationError(f"{option}: {shown} is not a tenant ID (a GUID such as "
                                   f"00000000-0000-0000-0000-000000000000)")
        return value.lower()
    choices = {"cloud": CLOUDS, "entra_edition": ENTRA_EDITIONS, "audit": AUDIT_PLANS}.get(key)
    if choices is not None:
        if value not in choices:
            raise DeclarationError(f"{option}: {shown} is not one of {', '.join(choices)}")
        return value
    from valkyrie_ir.sendgrid.ingest import IntakeError, parse_utc
    try:
        return parse_utc(value, option)
    except IntakeError as e:
        raise DeclarationError(str(e)) from None


# Characters a note may not hold besides those of Unicode categories Cc, Cf, Zl and Zp: characters that show nothing
# though they are letters, marks or symbols (the set tests/test_invisible_characters.py checks the repository for).
_BLANK_LOOKING = frozenset((0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800))
_REFUSED_CATEGORIES = ("Cc", "Cf", "Zl", "Zp")


def _refused(ch: str) -> bool:
    return unicodedata.category(ch) in _REFUSED_CATEGORIES or ord(ch) in _BLANK_LOOKING


def check_note(note: str) -> str:
    """A note as recorded: any text up to MAX_NOTE characters without a character of Unicode category Cc (control),
    Cf (format: bidirectional controls, zero-width characters, the soft hyphen, tag characters), Zl or Zp (line and
    paragraph separators), nor one of the blank-looking characters of _BLANK_LOOKING: it is shown on one line, as
    written. The refusal names the first such character by its code point (``U+202E``), never as itself."""
    if not isinstance(note, str) or not note.strip():
        raise DeclarationError("--note: an empty note")
    if len(note) > MAX_NOTE:
        raise DeclarationError(f"--note: {len(note):,} characters, more than {MAX_NOTE:,}")
    for i, ch in enumerate(note, 1):
        if _refused(ch):
            n = sum(1 for c in note if _refused(c))
            raise DeclarationError(f"--note: holds a control, format, line-separator or blank-looking character "
                                   f"(U+{ord(ch):04X}, category {unicodedata.category(ch)}, at character {i:,}"
                                   f"{f'; {n:,} in all' if n > 1 else ''})")
    return note


def history(data: dict) -> list[dict]:
    """The declarations of a manifest, in the order they were made (empty when there are none)."""
    d = data.get("declarations")
    return list(d) if isinstance(d, list) else []


def damage(value) -> list[str]:
    """Why a manifest's ``declarations`` value is not one valkyrie-ir wrote, or []."""
    if not isinstance(value, list):
        return ["its 'declarations' is not a list"]
    out = []
    for i, d in enumerate(value, 1):
        if not isinstance(d, dict):
            out.append(f"declaration {i} is not an object")
            continue
        if not (isinstance(d.get("declared_utc"), str) and _DECLARED.fullmatch(d["declared_utc"])):
            out.append(f"declaration {i} has no declared_utc time")
        if d.get("basis") != BASIS:
            out.append(f"declaration {i} has no basis {BASIS!r}")
        st = d.get("statements")
        if not isinstance(st, dict) or not all(k in KEYS and isinstance(v, str) for k, v in st.items()):
            out.append(f"declaration {i} has statements that are not an object of known keys and strings")
        elif any(k in TIME_KEYS and not _STAMP.fullmatch(v) for k, v in st.items()):
            out.append(f"declaration {i} has a time statement that is not YYYY-MM-DDTHH:MM:SSZ")
        if "note" in d and not isinstance(d["note"], str):
            out.append(f"declaration {i} has a note that is not a string")
    return out


def record(data: dict, statements: dict, note: str | None, declared_utc: str) -> dict:
    """Append one declaration to the manifest ``data`` and return it."""
    d = {"declared_utc": declared_utc, "basis": BASIS, "statements": dict(statements)}
    if note is not None:
        d["note"] = note
    data.setdefault("declarations", []).append(d)
    return d


def current(data: dict) -> dict[str, dict]:
    """The statements in force: {key: {value, declared_utc, basis, declaration (1-based), replaced (how many
    earlier statements of the key it replaces)}}."""
    out: dict[str, dict] = {}
    for i, d in enumerate(history(data), 1):
        for k, v in (d.get("statements") or {}).items():
            before = out.get(k)
            out[k] = {"value": v, "declared_utc": d.get("declared_utc"), "basis": d.get("basis"), "declaration": i,
                      "replaced": 0 if before is None else before["replaced"] + 1}
    return out


def utc_value(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# ----- comparison with the evidence ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Fact:
    """What the case's evidence states about a key. ``relation``: ``equals`` (the statement must have this value),
    ``one_of`` (the statement must be one of the comma-separated values) or ``off_at`` (auditing was off at the time ``value``, which contradicts auditing on since an earlier time).
    ``source``: the evidence that states it, as shown to the analyst (a snapshot kind and its evidence IDs)."""
    key: str
    relation: str
    value: str
    source: str
    evidence_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class Conflict:
    key: str
    stated: str
    fact: Fact

    def text(self) -> str:
        option = KEYS[self.key][0]
        if self.fact.relation == "off_at":
            seen = f"auditing off at {self.fact.value}"
        elif self.fact.relation == "one_of":
            seen = "one of " + ", ".join(repr(v) for v in self.fact.value.split(","))
        else:
            seen = repr(self.fact.value)
        return (f"{option} {self.stated!r} ({BASIS}) is contradicted by {self.fact.source}: {seen}. Both are kept "
                f"and both are shown")


def conflicts(statements: dict[str, dict], facts: list[Fact]) -> list[Conflict]:
    """The statements in force (current()) that a fact contradicts. A fact of another key is not read."""
    out = []
    for f in facts:
        s = statements.get(f.key)
        if s is None:
            continue
        if f.relation == "equals" and s["value"] != f.value:
            out.append(Conflict(f.key, s["value"], f))
        elif f.relation == "one_of" and s["value"] not in f.value.split(","):
            out.append(Conflict(f.key, s["value"], f))
        elif f.relation == "off_at" and f.key == "auditing_on_since" and utc_value(s["value"]) <= utc_value(f.value):
            out.append(Conflict(f.key, s["value"], f))
    return out


def tenant_facts(data: dict) -> list[Fact]:
    """The organization tenant IDs the records of each evidence entry name (``tenant_ids``, written by the Microsoft
    365 parsers), less those intake kept as cross-tenant (``cross_tenant``, ``--allow-other-tenant``): a tenant ID
    stated by the analyst that is not among them is contradicted by the entry. An entry whose records name no
    organization tenant (the Entra ID shapes) states no fact."""
    out = []
    for e in data.get("evidence") or []:
        ids = e.get("tenant_ids") if isinstance(e, dict) else None
        if isinstance(ids, list) and ids and all(isinstance(x, str) and _GUID.fullmatch(x) for x in ids):
            ct = e.get("cross_tenant")
            other = {x.lower() for x in (ct.get("tenant_ids") or [])} if isinstance(ct, dict) else set()
            own = sorted({x.lower() for x in ids} - other)
            if own:
                out.append(Fact("tenant_id", "one_of", ",".join(own),
                                f"the tenant IDs of evidence {e.get('evidence_id')}", (e.get("evidence_id"),)))
    return out


# The functions that read facts from a case's evidence, each (case) -> list[Fact]. The Microsoft 365 snapshot kinds
# (organization, audit configuration, licenses) add theirs when their parsers exist.
FACT_SOURCES = [lambda case: tenant_facts(case.data)]


def facts(case) -> list[Fact]:
    return [f for fn in FACT_SOURCES for f in fn(case)]
