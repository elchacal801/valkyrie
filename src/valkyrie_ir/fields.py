"""Field states and field roles: what each field a parser reads held, per evidence entry, and what each identity and
IP field stands for.

**States.** Every field a parser reads gets one of STATES per record, counted per evidence entry into the table
``m365_field_stats`` (FIELD_STATS_SCHEMA; one row per evidence, field and state). Anything that is not
``populated`` is unknown, never "none": a rule that needs a field reports "not evaluable" for the records where it
is not ``populated``, with the count (FieldStats.evaluable). Counts run over every record of the file, before any
view is cut.

classify gives the state of one value. The states a parser decides from what it saw (FLAG_STATES: ``redacted``,
``unparseable``, ``serialization_damaged``, ``truncated_depth``, ``ambiguous``) are passed in as ``flag``; the
placeholder values (``vendor_placeholder``) come from the pack's knowledge file, never from this module.

**Roles.** Every field map (FieldMap) declares the role (ROLES) of each identity and IP field, and the ts_role
(valkyrie_ir.timemodel) of each time field. A recipient's or a
proxy's address is never an actor's (actor_fields), and a field that holds a list of principals (``multi``) is read
entry by entry, never merged into one principal.

The table definition is a constant here; the pack that writes it (the Microsoft 365 pack) includes it in its
schema. Pure Python: no DuckDB import (insert_rows takes the caller's connection).
"""

import re
from dataclasses import dataclass

STATES = ("populated", "empty", "null", "absent_or_empty", "not_in_export", "not_in_schema", "vendor_placeholder",
          "enum_mask_possible", "redacted", "unparseable", "serialization_damaged", "truncated_depth", "ambiguous")
MEANINGS = {
    "populated": "a value is present",
    "empty": "the field is present and empty",
    "null": "JSON null",
    "absent_or_empty": "a CSV cell that cannot tell \"no such value\" from \"empty\"",
    "not_in_export": "the column or key is missing from this file",
    "not_in_schema": "the path cannot carry the field",
    "vendor_placeholder": "a placeholder value listed in the pack's placeholder knowledge file with its source",
    "enum_mask_possible": "an evolvable enum field read from a Graph list whose request did not carry "
                          "Prefer: include-unknown-enum-members, or where that is not recorded",
    "redacted": "a value replaced by the collector or the analyst, recorded as such",
    "unparseable": "a value that does not parse (such as AuditData that is not JSON)",
    "serialization_damaged": "a PowerShell type name where an object was expected",
    "truncated_depth": "ConvertTo-Json output cut at its depth limit, where the cut is visible in the value",
    "ambiguous": "a value that fits two readings (a date whose day and month can swap)",
}
FLAG_STATES = ("redacted", "unparseable", "serialization_damaged", "truncated_depth", "ambiguous")
SOURCES = ("csv", "json")

ROLES = ("actor", "effective_identity", "target", "recipient", "sender", "client_app", "resource", "device", "proxy")
NEVER_ACTOR = ("recipient", "proxy")
KINDS = ("identity", "ip", "time", "other")   # identity and ip fields declare a role; time fields a ts_role

FIELD_STATS_TABLE = "m365_field_stats"
FIELD_STATS_SCHEMA = """
CREATE TABLE IF NOT EXISTS m365_field_stats (
    evidence_id INTEGER NOT NULL,
    field       VARCHAR NOT NULL,   -- the field map's field name
    state       VARCHAR NOT NULL,   -- one of valkyrie_ir.fields.STATES
    n           BIGINT  NOT NULL    -- records of the evidence entry with the field in that state
);
"""

_FIELD = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SHAPE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class _Missing:
    """The value of a column or key the file does not have."""
    __slots__ = ()

    def __repr__(self):
        return "MISSING"


MISSING = _Missing()


def classify(value, *, source: str, in_schema: bool = True, placeholders=(), enum_mask: bool = False,
             flag: str | None = None) -> str:
    """The state of one value.

    ``source`` is ``csv`` (a cell: ``""`` cannot tell no value from an empty one) or ``json`` (``None`` is JSON
    null; ``""``, ``[]`` and ``{}`` are empty). MISSING is a column or key the file does not have. In order:

    1. ``flag``, a state of FLAG_STATES the parser decided;
    2. ``not_in_schema`` when the path cannot carry the field (``in_schema`` false) and no value is there;
    3. ``not_in_export`` for MISSING;
    4. ``enum_mask_possible`` for any value of an evolvable enum read without the Prefer header (``enum_mask``):
       the page does not say what is returned in place of a newer member, so no value of it is taken as read;
    5. ``null``, ``empty`` or ``absent_or_empty``;
    6. ``vendor_placeholder`` for a value in ``placeholders``;
    7. ``populated``.
    """
    if source not in SOURCES:
        raise ValueError(f"source {source!r} is not one of {SOURCES}")
    if flag is not None:
        if flag not in FLAG_STATES:
            raise ValueError(f"flag {flag!r} is not one of {FLAG_STATES}")
        return flag
    blank = value is MISSING or value is None or (isinstance(value, (str, list, dict)) and len(value) == 0)
    if not in_schema and blank:
        return "not_in_schema"
    if value is MISSING:
        return "not_in_export"
    if enum_mask:
        return "enum_mask_possible"
    if source == "json":
        if value is None:
            return "null"
        if isinstance(value, (str, list, dict)) and len(value) == 0:
            return "empty"
    else:
        if value is None or value == "":
            return "absent_or_empty"
    if isinstance(value, str) and value in placeholders:
        return "vendor_placeholder"
    return "populated"


class FieldStats:
    """Counts of states per field over the records of one evidence entry."""

    def __init__(self):
        self._n: dict[tuple[str, str], int] = {}

    def add(self, field: str, state: str, n: int = 1) -> None:
        if not isinstance(field, str) or not _FIELD.fullmatch(field):
            raise ValueError(f"field name {field!r} is not a lower-case identifier")
        if state not in STATES:
            raise ValueError(f"state {state!r} is not one of the field states")
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("a count is a positive whole number")
        self._n[(field, state)] = self._n.get((field, state), 0) + n

    def record(self, field: str, value, **kw) -> str:
        """Classify ``value`` (classify's arguments) and count it; return the state."""
        state = classify(value, **kw)
        self.add(field, state)
        return state

    def merge(self, other: "FieldStats") -> None:
        for (f, s), n in other._n.items():
            self.add(f, s, n)

    def fields(self) -> list[str]:
        return sorted({f for f, _ in self._n})

    def counts(self, field: str) -> dict[str, int]:
        """{state: records} for ``field``, in STATES order; {} for a field never read."""
        return {s: self._n[(field, s)] for s in STATES if (field, s) in self._n}

    def evaluable(self, field: str) -> dict:
        """What a rule that needs ``field`` can use: ``populated`` records, ``not_evaluable`` records (every other
        state) with the count per state, and ``read``. A field never read gives ``read`` false and no count, never
        zero records of each."""
        c = self.counts(field)
        if not c:
            return {"field": field, "read": False, "populated": None, "not_evaluable": None, "by_state": {}}
        pop = c.get("populated", 0)
        return {"field": field, "read": True, "populated": pop, "not_evaluable": sum(c.values()) - pop,
                "by_state": {s: n for s, n in c.items() if s != "populated"}}

    def rows(self, evidence_id: int) -> list[tuple[int, str, str, int]]:
        """The ``m365_field_stats`` rows of entry ``evidence_id``, by field then state order."""
        if isinstance(evidence_id, bool) or not isinstance(evidence_id, int) or evidence_id < 1:
            raise ValueError("evidence_id is a positive whole number")
        return [(evidence_id, f, s, self._n[(f, s)])
                for f in self.fields() for s in STATES if (f, s) in self._n]


def insert_rows(con, rows) -> int:
    """Insert ``m365_field_stats`` rows on the caller's connection (inside the intake transaction); return the
    count."""
    rows = list(rows)
    for r in rows:
        if len(r) != 4 or r[2] not in STATES:
            raise ValueError(f"not an m365_field_stats row: {r!r}")
    if rows:
        con.executemany(f"INSERT INTO {FIELD_STATS_TABLE} (evidence_id, field, state, n) VALUES (?, ?, ?, ?)", rows)
    return len(rows)


# ----- field maps and roles ------------------------------------------------------------------------------------

@dataclass(frozen=True)
class FieldSpec:
    """One field a parser reads: its name, where it is read from (a column or a dotted key path, as the parser
    names it), its kind, and its role (identity and ip fields) or ts_role (time fields, timemodel.TS_ROLES).
    ``multi``: a list of principals read entry by entry, never merged. ``enum``: an evolvable enum (classify's
    ``enum_mask``)."""
    name: str
    source: str
    kind: str
    role: str | None = None
    multi: bool = False
    ts_role: str | None = None
    enum: bool = False


@dataclass(frozen=True)
class FieldMap:
    shape: str
    fields: tuple[FieldSpec, ...]

    def problems(self) -> list[str]:
        from valkyrie_ir import timemodel
        out: list[str] = []
        if not isinstance(self.shape, str) or not _SHAPE.fullmatch(self.shape):
            out.append(f"shape {self.shape!r} is not a lower-case token")
        names = [f.name for f in self.fields]
        for n in sorted({x for x in names if names.count(x) > 1}):
            out.append(f"field {n!r} is declared more than once")
        for f in self.fields:
            if not isinstance(f.name, str) or not _FIELD.fullmatch(f.name):
                out.append(f"field name {f.name!r} is not a lower-case identifier")
            if not isinstance(f.source, str) or not f.source:
                out.append(f"field {f.name!r} names no source column or key")
            if f.kind not in KINDS:
                out.append(f"field {f.name!r}: kind {f.kind!r} is not one of {KINDS}")
            if f.kind in ("identity", "ip"):
                if f.role not in ROLES:
                    out.append(f"field {f.name!r} ({f.kind}) declares no role of {ROLES}")
            elif f.role is not None:
                out.append(f"field {f.name!r} ({f.kind}) declares a role; only identity and ip fields do")
            if f.kind == "time":
                if f.ts_role not in timemodel.TS_ROLES:
                    out.append(f"field {f.name!r} (time) declares no ts_role of {timemodel.TS_ROLES}")
            elif f.ts_role is not None:
                out.append(f"field {f.name!r} ({f.kind}) declares a ts_role; only time fields do")
            if f.multi and f.kind != "identity":
                out.append(f"field {f.name!r}: only an identity field is read as a list of principals")
        actors = {f.source for f in self.fields if f.role == "actor"}
        for f in self.fields:
            if f.role in NEVER_ACTOR and f.source in actors:
                out.append(f"source {f.source!r} is read as an actor and as a {f.role}; a {f.role}'s value is "
                           "never an actor's")
        return out

    def check(self) -> "FieldMap":
        p = self.problems()
        if p:
            raise ValueError(f"field map {self.shape!r}: " + "; ".join(p))
        return self

    def field(self, name: str) -> FieldSpec:
        for f in self.fields:
            if f.name == name:
                return f
        raise KeyError(name)

    def with_role(self, role: str) -> tuple[FieldSpec, ...]:
        if role not in ROLES:
            raise ValueError(f"role {role!r} is not one of {ROLES}")
        return tuple(f for f in self.fields if f.role == role)


def actor_fields(fmap: FieldMap) -> tuple[FieldSpec, ...]:
    """The fields whose values are actors: role ``actor`` only. A recipient's or a proxy's field never is."""
    return fmap.with_role("actor")


def list_entries(spec: FieldSpec, entries, *, id_key: str, type_key: str) -> list[dict]:
    """The entries of a ``multi`` field (such as the ``Actor`` list of a UAL record), one observation each, in
    order, each with the field's role, its state and the entry's own type as written: never merged into one
    principal. ``id_key`` and ``type_key`` name the keys of an entry, as the field map's vendor schema gives them.
    An entry that is not an object is kept as ``unparseable``."""
    if not spec.multi:
        raise ValueError(f"field {spec.name!r} is not a list of principals")
    if entries is MISSING or entries is None:
        return []
    items = entries if isinstance(entries, list) else [entries]
    out = []
    for i, e in enumerate(items):
        if isinstance(e, dict) and isinstance(entries, list):
            value = e.get(id_key, MISSING)
            out.append({"field": spec.name, "role": spec.role, "index": i,
                        "state": classify(value, source="json"), "value": None if value is MISSING else value,
                        "type_raw": e.get(type_key)})
        else:
            out.append({"field": spec.name, "role": spec.role, "index": i, "state": "unparseable", "value": e,
                        "type_raw": None})
    return out
