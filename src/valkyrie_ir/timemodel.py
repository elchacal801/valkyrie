"""The time model: what each timestamp of a record is, how it was placed in UTC, and the dated boundaries that
change how a date reads.

Every timestamp column set of the Microsoft 365 tables is ``ts_raw`` (verbatim), ``ts_utc``, ``ts_precision``,
``ts_assumed_tz`` (as ``sg_event``) plus two columns (TS_COLUMNS, ts_columns_sql):

- ``ts_role`` (TS_ROLES): ``occurred`` (the activity time), ``recorded`` (when the service logged it),
  ``collected`` or ``ingested``. A parser declares the role of each time field it reads (fields.FieldSpec
  ``ts_role``); where the vendor schema does not say which a field is, the role is ``unstated``.
- ``ts_basis`` (TS_BASES): how the value was placed in UTC. ts_basis names the weakest step it took: ``assumed``
  (``--assume-tz``) before ``format_stated`` (``--ts-format``) before ``utc_by_column`` (a header that names UTC)
  before ``offset_in_value``; ``utc_by_schema`` is a value without an offset in a field that the vendor's schema
  page states is UTC (such as the UAL ``CreationTime``), placed by that statement alone. A value that no offset,
  header, schema statement or assumed zone places in UTC has no basis and is refused.

**Boundaries.** ``knowledge/m365/boundaries.json`` holds the dated boundaries, each with its claim tags and source
pages (boundaries). A boundary of month precision covers its whole month, and one at the end of a month
(``month_end``) is placed no closer than its month, so that a date inside that month reads as undecided (None)
against it (Boundary.on_or_after), never as before or after.

Pure Python, no DuckDB.
"""

import calendar
import re
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path

TS_ROLES = ("occurred", "recorded", "collected", "ingested", "unstated")
TS_BASES = ("offset_in_value", "utc_by_column", "assumed", "format_stated", "utc_by_schema")
TS_PRECISIONS = ("s", "ms", "subsecond", "minute", "day")
TS_COLUMNS = (("ts_raw", "VARCHAR"), ("ts_utc", "TIMESTAMP"), ("ts_precision", "VARCHAR"),
              ("ts_assumed_tz", "BOOLEAN"), ("ts_role", "VARCHAR"), ("ts_basis", "VARCHAR"))

BOUNDARIES_FILE = Path(__file__).resolve().parent / "knowledge" / "m365" / "boundaries.json"
PRECISIONS = ("day", "month", "month_end")
RELEASES = ("0.3.0", "0.3.1")
FAMILIES = ("ual", "signin", "dir_audit", "trace", "snapshot")   # as valkyrie_ir.coverage.FAMILIES

_ID = re.compile(r"^[a-z][a-z0-9_-]{0,79}$")
_DAY = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_MONTH = re.compile(r"^[0-9]{4}-[0-9]{2}$")


def ts_columns_sql(indent: str = "    ") -> str:
    """The column definitions of a timestamp column set, for a CREATE TABLE statement."""
    return ",\n".join(f"{indent}{name:<14}{kind}" for name, kind in TS_COLUMNS)


def ts_basis(*, offset_in_value: bool, utc_by_column: bool, tz_assumed: bool, format_stated: bool,
             utc_by_schema: bool = False) -> str:
    """The basis of a value placed in UTC: the weakest step that placed it (see the module docstring). Raises
    ValueError for a value with no offset, no UTC header, no schema statement and no assumed zone."""
    if not (offset_in_value or utc_by_column or tz_assumed or utc_by_schema):
        raise ValueError("a time without an offset, a UTC header, a schema that states UTC or an assumed time zone "
                         "cannot be placed in UTC")
    if tz_assumed and not offset_in_value and not utc_by_column and not utc_by_schema:
        return "assumed"
    if format_stated:
        return "format_stated"
    if utc_by_column:
        return "utc_by_column"
    return "offset_in_value" if offset_in_value else "utc_by_schema"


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


def _entry_problems(e: dict) -> list[str]:
    """The checks of the time model on one entry of the boundaries file (the common schema is checked by
    valkyrie_ir.knowledge.dated)."""
    out: list[str] = []
    p, d = e.get("precision"), str(e.get("date", ""))
    if p not in PRECISIONS:
        out.append(f"precision {p!r} is not one of {PRECISIONS}")
    elif not (_DAY if p == "day" else _MONTH).fullmatch(d):
        out.append(f"date {d!r} does not match precision {p!r}")
    else:
        try:
            date.fromisoformat(d if p == "day" else d + "-01")
        except ValueError:
            out.append(f"{d!r} is not a date")
    if e.get("family") not in FAMILIES:
        out.append(f"family {e.get('family')!r} is not one of {FAMILIES}")
    if not isinstance(e.get("kind"), str) or not _ID.fullmatch(e["kind"]):
        out.append("has no kind")
    if not isinstance(e.get("statement"), str) or not e["statement"].strip():
        out.append("has no statement")
    if e.get("used_in") not in RELEASES:
        out.append(f"used_in {e.get('used_in')!r} is not one of {RELEASES}")
    return out


def load_boundaries(path=BOUNDARIES_FILE) -> tuple[Boundary, ...]:
    """Read and check a boundaries file with the loader and schema of the dated knowledge files
    (valkyrie_ir.knowledge.dated), every source and entry with claim tags; raise ValueError with every problem
    found."""
    from valkyrie_ir.knowledge import dated

    kf = dated.load(path, _entry_problems, require_claims=True)
    by_id = {s.id: {"id": s.id, "url": s.url, "page_updated": s.page_updated, "claims": list(s.claims)}
             for s in kf.sources}
    known = {"id", "date", "precision", "kind", "family", "statement", "claims", "sources", "used_in"}
    return tuple(Boundary(e["id"], e["date"], e["precision"], e["kind"], e["family"], e["statement"],
                          tuple(e["claims"]), tuple(dict(by_id[r]) for r in e["sources"]), e["used_in"],
                          tuple(sorted((k, v) for k, v in e.items() if k not in known)))
                 for e in kf.entries)


@lru_cache(maxsize=1)
def boundaries() -> tuple[Boundary, ...]:
    """The boundaries of ``knowledge/m365/boundaries.json``."""
    return load_boundaries()


def boundary(boundary_id: str) -> Boundary:
    for b in boundaries():
        if b.id == boundary_id:
            return b
    raise KeyError(boundary_id)
