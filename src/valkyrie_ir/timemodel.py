"""The time model: what each timestamp of a record is, how it was placed in UTC, and the dated boundaries that
change how a date reads.

Every timestamp column set of the Microsoft 365 tables is ``ts_raw`` (verbatim), ``ts_utc``, ``ts_precision``,
``ts_assumed_tz`` (as ``sg_event``) plus two columns (TS_COLUMNS, ts_columns_sql):

- ``ts_role`` (TS_ROLES): ``occurred`` (the activity time), ``recorded`` (when the service logged it),
  ``collected`` or ``ingested``. A parser declares the role of each time field it reads (fields.FieldSpec
  ``ts_role``); where the vendor schema does not say which a field is, the role is ``unstated``.
- ``ts_basis`` (TS_BASES): how the value was placed in UTC. ts_basis names the weakest step it took: ``assumed``
  (``--assume-tz``) before ``format_stated`` (``--ts-format``) before ``utc_by_column`` (a header that names UTC)
  before ``offset_in_value``. A value that no offset, header or assumed zone places in UTC has no basis and is
  refused.

**Boundaries.** ``knowledge/m365/boundaries.json`` holds the dated boundaries, each with its claim tags and source
pages (boundaries). A boundary of month precision covers its whole month, and one at the end of a month
(``month_end``) is placed no closer than its month, so that a date inside that month reads as undecided (None)
against it (Boundary.on_or_after), never as before or after.

Pure Python, no DuckDB.
"""

import calendar
import json
import re
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path

TS_ROLES = ("occurred", "recorded", "collected", "ingested", "unstated")
TS_BASES = ("offset_in_value", "utc_by_column", "assumed", "format_stated")
TS_PRECISIONS = ("s", "ms", "subsecond", "minute", "day")
TS_COLUMNS = (("ts_raw", "VARCHAR"), ("ts_utc", "TIMESTAMP"), ("ts_precision", "VARCHAR"),
              ("ts_assumed_tz", "BOOLEAN"), ("ts_role", "VARCHAR"), ("ts_basis", "VARCHAR"))

BOUNDARIES_FILE = Path(__file__).resolve().parent / "knowledge" / "m365" / "boundaries.json"
PRECISIONS = ("day", "month", "month_end")
RELEASES = ("0.3.0", "0.3.1")
FAMILIES = ("ual", "signin", "dir_audit", "trace", "snapshot")   # as valkyrie_ir.coverage.FAMILIES

_ID = re.compile(r"^[a-z][a-z0-9_-]{0,79}$")
_CLAIM = re.compile(r"^[A-F][0-9]{1,2}$")
_DAY = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_MONTH = re.compile(r"^[0-9]{4}-[0-9]{2}$")


def ts_columns_sql(indent: str = "    ") -> str:
    """The column definitions of a timestamp column set, for a CREATE TABLE statement."""
    return ",\n".join(f"{indent}{name:<14}{kind}" for name, kind in TS_COLUMNS)


def ts_basis(*, offset_in_value: bool, utc_by_column: bool, tz_assumed: bool, format_stated: bool) -> str:
    """The basis of a value placed in UTC: the weakest step that placed it (see the module docstring). Raises
    ValueError for a value with no offset, no UTC header and no assumed zone."""
    if not (offset_in_value or utc_by_column or tz_assumed):
        raise ValueError("a time without an offset, a UTC header or an assumed time zone cannot be placed in UTC")
    if tz_assumed and not offset_in_value and not utc_by_column:
        return "assumed"
    if format_stated:
        return "format_stated"
    return "utc_by_column" if utc_by_column else "offset_in_value"


def ts_assumed_tz(basis: str) -> bool:
    """The ``ts_assumed_tz`` column for ``basis``: true when the zone was assumed."""
    if basis not in TS_BASES:
        raise ValueError(f"ts_basis {basis!r} is not one of {TS_BASES}")
    return basis == "assumed"


def check_ts_role(role) -> str:
    if role not in TS_ROLES:
        raise ValueError(f"ts_role {role!r} is not one of {TS_ROLES}")
    return role


# ----- boundaries ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Boundary:
    id: str
    date: str          # YYYY-MM-DD (precision day) or YYYY-MM (month, month_end)
    precision: str
    kind: str
    family: str
    statement: str
    claims: tuple[str, ...]
    sources: tuple[dict, ...]   # {id, url, page_updated, claims}
    used_in: str
    extra: tuple[tuple[str, object], ...] = ()

    def span(self) -> tuple[date, date]:
        """The first and last day the boundary may fall on."""
        if self.precision == "day":
            d = date.fromisoformat(self.date)
            return d, d
        y, m = (int(x) for x in self.date.split("-"))
        return date(y, m, 1), date(y, m, calendar.monthrange(y, m)[1])

    def on_or_after(self, d: date) -> bool | None:
        """Whether day ``d`` is on or after the boundary: None when ``d`` falls inside an imprecise boundary's
        span and the answer cannot be decided."""
        first, last = self.span()
        if self.precision == "day":
            return d >= first
        if d > last:
            return True
        if d < first:
            return False
        return None

    def get(self, key: str):
        return dict(self.extra).get(key)


def _problems(doc) -> list[str]:
    out: list[str] = []
    if not isinstance(doc, dict):
        return ["the file does not hold a JSON object"]
    if doc.get("schema_version") != 1:
        out.append("schema_version is not 1")
    if not isinstance(doc.get("as_of"), str) or not _DAY.fullmatch(doc["as_of"]):
        out.append("as_of is not a date")
    sources = doc.get("sources")
    if not isinstance(sources, list) or not sources:
        return out + ["sources is not a list of source pages"]
    ids = set()
    for s in sources:
        if not isinstance(s, dict) or not _ID.fullmatch(str(s.get("id", ""))):
            out.append(f"a source has no id: {s!r}"[:200])
            continue
        if s["id"] in ids:
            out.append(f"source {s['id']!r} is listed twice")
        ids.add(s["id"])
        if not str(s.get("url", "")).startswith("https://"):
            out.append(f"source {s['id']!r} has no https URL")
        if not isinstance(s.get("page_updated"), str) or not _DAY.fullmatch(s["page_updated"]):
            out.append(f"source {s['id']!r} has no page_updated date")
        if not s.get("claims") or any(not _CLAIM.fullmatch(str(c)) for c in s["claims"]):
            out.append(f"source {s['id']!r} has no claim tags")
    entries = doc.get("entries")
    if not isinstance(entries, list) or not entries:
        return out + ["entries is not a list"]
    seen = set()
    for e in entries:
        if not isinstance(e, dict) or not _ID.fullmatch(str(e.get("id", ""))):
            out.append(f"an entry has no id: {e!r}"[:200])
            continue
        i = e["id"]
        if i in seen:
            out.append(f"entry {i!r} is listed twice")
        seen.add(i)
        p, d = e.get("precision"), str(e.get("date", ""))
        if p not in PRECISIONS:
            out.append(f"entry {i!r}: precision {p!r} is not one of {PRECISIONS}")
        elif not (_DAY if p == "day" else _MONTH).fullmatch(d):
            out.append(f"entry {i!r}: date {d!r} does not match precision {p!r}")
        else:
            try:
                date.fromisoformat(d if p == "day" else d + "-01")
            except ValueError:
                out.append(f"entry {i!r}: {d!r} is not a date")
        if e.get("family") not in FAMILIES:
            out.append(f"entry {i!r}: family {e.get('family')!r} is not one of {FAMILIES}")
        if not isinstance(e.get("kind"), str) or not _ID.fullmatch(e["kind"]):
            out.append(f"entry {i!r} has no kind")
        if not isinstance(e.get("statement"), str) or not e["statement"].strip():
            out.append(f"entry {i!r} has no statement")
        if not e.get("claims") or any(not _CLAIM.fullmatch(str(c)) for c in e["claims"]):
            out.append(f"entry {i!r} has no claim tags")
        refs = e.get("sources")
        if not refs or any(r not in ids for r in refs):
            out.append(f"entry {i!r} names a source that is not listed")
        if e.get("used_in") not in RELEASES:
            out.append(f"entry {i!r}: used_in {e.get('used_in')!r} is not one of {RELEASES}")
    return out


def load_boundaries(path=BOUNDARIES_FILE) -> tuple[Boundary, ...]:
    """Read and check a boundaries file; raise ValueError with every problem found."""
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
    problems = _problems(doc)
    if problems:
        raise ValueError(f"{Path(path).name}: " + "; ".join(problems))
    by_id = {s["id"]: s for s in doc["sources"]}
    known = {"id", "date", "precision", "kind", "family", "statement", "claims", "sources", "used_in"}
    return tuple(Boundary(e["id"], e["date"], e["precision"], e["kind"], e["family"], e["statement"],
                          tuple(e["claims"]), tuple(dict(by_id[r]) for r in e["sources"]), e["used_in"],
                          tuple(sorted((k, v) for k, v in e.items() if k not in known)))
                 for e in doc["entries"])


@lru_cache(maxsize=1)
def boundaries() -> tuple[Boundary, ...]:
    """The boundaries of ``knowledge/m365/boundaries.json``."""
    return load_boundaries()


def boundary(boundary_id: str) -> Boundary:
    for b in boundaries():
        if b.id == boundary_id:
            return b
    raise KeyError(boundary_id)
