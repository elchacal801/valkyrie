"""The dated knowledge files of ``knowledge/m365/``: one loader and one schema for every file.

Each file is a JSON object with:

- ``schema_version``: 1.
- ``as_of``: the date (YYYY-MM-DD) the file's entries were last checked against their sources.
- ``sources``: the pages the entries rest on, each with ``id``, ``url`` (https), ``checked`` (the date its page was
  last read for this file), ``page_updated`` (the date the page shows, or ``"not shown"`` for a page that shows
  none) and ``claims`` (the claim tags of ``.v030-design/claims-verified.md`` the page supports; empty for a page no
  claim tag covers). A source may add ``note``.
- ``entries``: a list of objects, each with a unique ``id`` and ``sources`` (the ids of listed sources it rests on).
  What else an entry holds is the file's own schema (FILE_CHECKS); an entry may add ``claims`` (claim tags, each
  supported by one of its sources), ``quote`` (the words of a source the entry rests on) and ``note``.

A file that does not fit is refused with every problem found (ValueError), never read in part. ``m365(name)`` reads
``knowledge/m365/<name>.json`` with its file's checks; ``load(path, ...)`` reads any file with the checks given.

Pure Python, no DuckDB.
"""

import json
import re
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path

from valkyrie_ir.registry import M365_SOURCE_TYPE_NAMES

M365_DIR = Path(__file__).resolve().parent / "m365"
SCHEMA_VERSION = 1
NOT_SHOWN = "not shown"
FAMILIES = ("ual", "signin", "dir_audit", "trace", "snapshot")   # as valkyrie_ir.coverage.FAMILIES

_ID = re.compile(r"^[a-z][a-z0-9_.-]{0,79}$")
_CLAIM = re.compile(r"^[A-F][0-9]{1,2}$")
_DAY = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TOP = {"schema_version", "as_of", "sources", "entries", "note", "checked_in"}
_SOURCE = {"id", "url", "checked", "page_updated", "claims", "note"}


@dataclass(frozen=True)
class Source:
    id: str
    url: str
    checked: str
    page_updated: str
    claims: tuple[str, ...]
    note: str | None = None


@dataclass(frozen=True)
class KnowledgeFile:
    name: str
    as_of: str
    sources: tuple[Source, ...]
    entries: tuple[dict, ...]

    def source(self, source_id: str) -> Source:
        for s in self.sources:
            if s.id == source_id:
                return s
        raise KeyError(source_id)

    def entry(self, entry_id: str) -> dict:
        for e in self.entries:
            if e["id"] == entry_id:
                return dict(e)
        raise KeyError(entry_id)

    def sources_of(self, entry: dict) -> tuple[Source, ...]:
        return tuple(self.source(s) for s in entry["sources"])


def is_day(value) -> bool:
    """Whether ``value`` is a calendar date written YYYY-MM-DD (and nothing after it)."""
    if not isinstance(value, str) or not _DAY.fullmatch(value) or value.endswith("\n"):
        return False
    y, m, d = (int(x) for x in value.split("-"))
    try:
        date(y, m, d)
    except ValueError:
        return False
    return True


def _text(value) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def _tags(value) -> bool:
    return isinstance(value, list) and all(isinstance(c, str) and _CLAIM.fullmatch(c) and not c.endswith("\n")
                                           for c in value)


def _ident(value) -> bool:
    return isinstance(value, str) and bool(_ID.fullmatch(value)) and not value.endswith("\n")


def problems(doc, entry_check=None, *, allow_empty: bool = False, require_claims: bool = False) -> list[str]:
    """Every problem of a knowledge file's content: the common schema, then ``entry_check(entry) -> list[str]`` for
    each entry. ``require_claims``: every source and entry states claim tags. ``allow_empty``: a file may hold no
    entry."""
    out: list[str] = []
    if not isinstance(doc, dict):
        return ["the file does not hold a JSON object"]
    if doc.get("schema_version") != SCHEMA_VERSION or isinstance(doc.get("schema_version"), bool):
        out.append(f"schema_version is not {SCHEMA_VERSION}")
    if not is_day(doc.get("as_of")):
        out.append("as_of is not a date")
    for k in sorted(set(doc) - _TOP):
        out.append(f"key {k!r} is not part of the schema")
    sources = doc.get("sources")
    if not isinstance(sources, list) or not sources:
        return out + ["sources is not a list of source pages"]
    ids: dict[str, set] = {}
    for s in sources:
        if not isinstance(s, dict) or not _ident(s.get("id")):
            out.append(f"a source has no id: {s!r}"[:200])
            continue
        i = s["id"]
        if i in ids:
            out.append(f"source {i!r} is listed twice")
        url = s.get("url")
        if not (isinstance(url, str) and url.startswith("https://") and _text(url) and " " not in url):
            out.append(f"source {i!r} has no https URL")
        if not is_day(s.get("checked")):
            out.append(f"source {i!r} has no checked date")
        elif is_day(doc.get("as_of")) and s["checked"] > doc["as_of"]:
            out.append(f"source {i!r} was checked after the file's as_of date")
        pu = s.get("page_updated")
        if not (pu == NOT_SHOWN or is_day(pu)):
            out.append(f"source {i!r} has no page_updated date")
        claims = s.get("claims")
        if not _tags(claims) or (require_claims and not claims):
            out.append(f"source {i!r} has no claim tags" if require_claims else f"source {i!r}: claims is not a "
                       f"list of claim tags")
        if "note" in s and not _text(s["note"]):
            out.append(f"source {i!r} has an empty note")
        for k in sorted(set(s) - _SOURCE):
            out.append(f"source {i!r}: key {k!r} is not part of the schema")
        ids[i] = set(claims) if _tags(claims) else set()
    entries = doc.get("entries")
    if not isinstance(entries, list) or (not entries and not allow_empty):
        return out + ["entries is not a list"]
    seen = set()
    for e in entries:
        if not isinstance(e, dict) or not _ident(e.get("id")):
            out.append(f"an entry has no id: {e!r}"[:200])
            continue
        i = e["id"]
        if i in seen:
            out.append(f"entry {i!r} is listed twice")
        seen.add(i)
        refs = e.get("sources")
        if not isinstance(refs, list) or not refs or any(not isinstance(r, str) or r not in ids for r in refs):
            out.append(f"entry {i!r} names a source that is not listed")
            refs = []
        claims = e.get("claims", [] if not require_claims else None)
        if not _tags(claims) or (require_claims and not claims):
            out.append(f"entry {i!r} has no claim tags")
        elif refs and not set(claims) <= set().union(*(ids[r] for r in refs)):
            out.append(f"entry {i!r} states a claim tag that none of its sources supports")
        for k in ("quote", "note"):
            if k in e and not _text(e[k]):
                out.append(f"entry {i!r} has an empty {k}")
        if entry_check is not None:
            out += [f"entry {i!r}: {p}" for p in entry_check(e)]
    return out


def load(path, entry_check=None, *, allow_empty: bool = False, require_claims: bool = False) -> KnowledgeFile:
    """Read and check a knowledge file; raise ValueError with every problem found."""
    path = Path(path)
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    found = problems(doc, entry_check, allow_empty=allow_empty, require_claims=require_claims)
    if found:
        raise ValueError(f"{path.name}: " + "; ".join(found))
    srcs = tuple(Source(s["id"], s["url"], s["checked"], s["page_updated"], tuple(s["claims"]), s.get("note"))
                 for s in doc["sources"])
    return KnowledgeFile(path.stem, doc["as_of"], srcs, tuple(doc["entries"]))


# ----- the schema of each file ---------------------------------------------------------------------------------

def _keys(e: dict, required: dict, optional: dict | None = None) -> list[str]:
    """Problems of an entry against its file's keys: ``required`` and ``optional`` map a key to a test."""
    optional = optional or {}
    common = {"id", "sources", "claims", "quote", "note"}
    out = [f"{k} is missing or not valid" for k, ok in required.items() if k not in e or not ok(e[k])]
    out += [f"{k} is not valid" for k, ok in optional.items() if k in e and not ok(e[k])]
    out += [f"key {k!r} is not part of the schema" for k in sorted(set(e) - set(required) - set(optional) - common)]
    return out


def _count(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def _texts(v) -> bool:
    return isinstance(v, list) and bool(v) and all(_text(x) for x in v)


def _one_of(*values):
    return lambda v: v in values


COLLECTORS = ("purview-portal", "search-unifiedauditlog", "graph-auditlogquery", "mgmt-activity-api", "mes",
              "entra-portal", "graph", "exo-powershell", "eac", "hawk", "dfir-o365rc", "unknown")
COLLECTOR_FACTS = ("cap", "window", "reach", "rate", "license", "silent_drop", "cap_signal", "completeness_mode", "paging",
                   "availability", "default_filter", "list_scope")
UNITS = ("records", "results", "days", "hours", "queries", "submissions", "megabytes")


def _collector(e: dict) -> list[str]:
    out = _keys(e, {"collector": _one_of(*COLLECTORS), "path": _text, "fact": _one_of(*COLLECTOR_FACTS),
                    "statement": _text},
                {"value": _count, "unit": _one_of(*UNITS), "per": _text, "bound": _one_of("at_most", "at_least"),
                 "signal": _text, "families": lambda v: isinstance(v, list) and bool(v) and set(v) <= set(FAMILIES)})
    if ("value" in e) != ("unit" in e):
        out.append("value and unit come together")
    if "value" in e and "bound" not in e:
        out.append("a value states its bound (at_most or at_least)")
    return out


LICENSES = ("entra_free", "entra_p1", "entra_p2", "audit_standard", "e5_class_user", "any")
RETENTION_APPLIES = ("tenant", "acting_user", "non_user_records", "field")
REACH = ("stated", "not_stated")


def _segments(v) -> bool:
    if not isinstance(v, list) or not v:
        return False
    last = None
    for s in v:
        if not isinstance(s, dict) or set(s) - {"since", "days", "years"} or "since" not in s:
            return False
        if ("days" in s) == ("years" in s) or not _count(s.get("days", s.get("years"))):
            return False
        since = s["since"]
        if since is not None and not is_day(since):
            return False
        if (last is None) != (since is None) and last is not None:
            return False
        if last is not None and (since is None or (last != "" and since <= last)):
            return False
        last = since if since is not None else ""
    return v[0]["since"] is None


def _retention(e: dict) -> list[str]:
    return _keys(e, {"family": _one_of(*FAMILIES), "license": _one_of(*LICENSES),
                     "applies_to": _one_of(*RETENTION_APPLIES), "segments": _segments, "reach": _one_of(*REACH),
                     "statement": _text},
                 {"record_class": _text, "field": _text,
                  "workloads": lambda v: isinstance(v, list) and bool(v) and all(_text(x) for x in v)})


def _members(v) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(x, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", x)
                                                   for x in v) and len(set(v)) == len(v)


# The sentinel of an evolvable enum, as the resource pages write it (tokenIssuerType of the beta signIn resource
# writes it with a capital U)
SENTINELS = ("unknownFutureValue", "UnknownFutureValue")


def _evolvable(e: dict) -> list[str]:
    out = _keys(e, {"api_version": _one_of("v1.0", "beta"), "resource": _text, "property": _text,
                    "header": _one_of("Prefer: include-unknown-enum-members"), "members": _members,
                    "members_with_header": _members}, {"flags": lambda v: v is True})
    if not out and not set(e["members_with_header"]) <= set(e["members"]):
        out.append("members_with_header are not all among members")
    if not out and sum(s in e["members"] for s in SENTINELS) != 1:
        out.append("members do not list the sentinel unknownFutureValue (once)")
    return out


def _placeholder(e: dict) -> list[str]:
    return _keys(e, {"value": _text, "applies_to": _text, "statement": _text})


# A shape is no_parser until a parser reads it; then the kind of sample its parser is built from.
SHAPE_STATUSES = ("no_parser", "captured", "schema-derived", "legacy")


def _columns(v) -> bool:
    return isinstance(v, list) and bool(v) and all(_text(x) for x in v) and len(set(v)) == len(v)


def _shape(e: dict) -> list[str]:
    return _keys(e, {"source_type": _one_of(*M365_SOURCE_TYPE_NAMES, "ip-intel"),
                     "recognized_by": _text, "status": _one_of(*SHAPE_STATUSES)},
                 {"shape": _text, "columns": _columns, "extra_columns_kept_unmapped": _columns})


def _first_party_app(e: dict) -> list[str]:
    def names(v):
        return (isinstance(v, list) and bool(v) and all(isinstance(x, dict) and set(x) == {"name", "source"}
                                                        and _text(x["name"]) and _ident(x["source"]) for x in v))
    out = _keys(e, {"app_id": lambda v: isinstance(v, str) and bool(_GUID.fullmatch(v)), "names": names})
    if not out:
        if e["id"] != "app-" + e["app_id"]:
            out.append("id is not 'app-' and the app_id")
        if not {n["source"] for n in e["names"]} <= set(e["sources"]):
            out.append("a name names a source the entry does not list")
    return out


LICENSE_KINDS = ("service_plan", "sku", "status")
LICENSE_GRANTS = ("defender_plan1", "defender_plan2", "advanced_auditing")
RETENTION_CLASSES = ("e5_class_user", "audit_standard")


def _guid(v) -> bool:
    return isinstance(v, str) and bool(_GUID.fullmatch(v))


def _license(e: dict) -> list[str]:
    kind = e.get("kind")
    if kind == "service_plan":
        return _keys(e, {"kind": _text, "service_plan_id": _guid, "service_plan_name": _text, "friendly_name": _text,
                         "grants": _one_of(*LICENSE_GRANTS), "statement": _text})
    if kind == "sku":
        return _keys(e, {"kind": _text, "sku_id": _guid, "sku_part_number": _text, "product_name": _text,
                         "retention_class": _one_of(*RETENTION_CLASSES), "statement": _text})
    if kind == "status":
        out = _keys(e, {"kind": _text, "property": _text, "values": _columns, "in_force": _columns,
                        "not_in_force": _columns, "statement": _text})
        if not out and not set(e["in_force"]) | set(e["not_in_force"]) <= set(e["values"]):
            out.append("in_force or not_in_force names a value not among values")
        if not out and set(e["in_force"]) & set(e["not_in_force"]):
            out.append("a value is both in force and not in force")
        return out
    return [f"kind is not one of {LICENSE_KINDS}"]


SECURITY_LICENSE_RULES = ("defender_or_builtin", "defender_any", "defender_plan2", "all_exchange_online", "not_stated")
SCHEMA_BASES = ("inferred_from_names", "no_section")


def _security_record_type(e: dict) -> list[str]:
    out = _keys(e, {"record_type": _count,
                    "member": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z]+", v)),
                    "schema_basis": _one_of(*SCHEMA_BASES), "license_rule": _one_of(*SECURITY_LICENSE_RULES),
                    "statement": _text}, {"schema": _text})
    if not out and (e["schema_basis"] == "no_section") == ("schema" in e):
        out.append("a schema section is named exactly when schema_basis is inferred_from_names")
    if not out and e["id"] != f"rt.{e['record_type']}":
        out.append("id is not 'rt.' and the record type")
    return out


# name: (entry check, allow_empty, require_claims)
FILE_CHECKS = {
    "collectors": (_collector, False, False),
    "retention": (_retention, False, True),
    "evolvable_enums": (_evolvable, False, True),
    "placeholders": (_placeholder, True, False),
    "shapes": (_shape, True, False),
    "first_party_apps": (_first_party_app, False, False),
    "licenses": (_license, False, False),
    "security_record_types": (_security_record_type, False, True),
}


@lru_cache(maxsize=None)
def m365(name: str) -> KnowledgeFile:
    """``knowledge/m365/<name>.json`` read with its file's checks (FILE_CHECKS). The boundaries file is read by
    valkyrie_ir.timemodel.boundaries, with the checks of the time model."""
    if name not in FILE_CHECKS:
        raise KeyError(f"no knowledge file {name!r} (known: {', '.join(FILE_CHECKS)}, and boundaries)")
    check, empty, claims = FILE_CHECKS[name]
    return load(M365_DIR / f"{name}.json", check, allow_empty=empty, require_claims=claims)
