"""Coverage codes, causes, qualifiers and the scope model: what the evidence of a case covers, and why not where it
does not.

**Scope.** A coverage cell is ``(family, path, record class, principal set, UTC day)`` (Scope plus a day):

- ``family``: one of FAMILIES;
- ``path``: the export path, a lower-case token (for example a collector name);
- ``record class``: a token, for the UAL a workload or a group of record types, for sign-ins one of the four kinds;
- ``principal set``: PrincipalSet, ``tenant``, a recorded user filter (``user_filter``) or an owner scope
  (``owner``), whose members are pseudonyms, never addresses.

**Codes.** Each cell gets one code of CODES: the first, in ORDER, that applies to any part of the cell's span. Two
codes share order 6 (``vendor_held_unavailable`` before ``vendor_held_requested``). A query over a ``covered`` cell
that finds nothing answers ``logged_none_found``; over any other cell it answers with that cell's code
(query_answer).

**Causes** (CAUSES) belong to one code each. **Qualifiers** (QUALIFIERS) add to a code and never replace it; a
``covered`` cell with a qualifier reads "covered, with limits" (describe).

**What decides a code at a moment of a cell.** Packs contribute rules (``coverage_rules(case, con) -> list[Rule]``
in a pack interface module); the core combines them (combine):

- a FileSpan is the span of one evidence entry: for a file whose ``cap_state`` is ``capped``, only the span it
  holds. Where files hold a moment, the best of them decides it: ``covered`` when any uncapped file holds it, else
  ``capped``; its qualifiers are those every such file has, so that a second file can lift a limit and removing a
  file never takes one away;
- a Finding is a rule's statement over a span. ``not_observable``, ``not_recording`` and
  ``recording_not_established`` apply whether or not a file holds the moment; ``gap_unexplained`` applies only
  where a file holds it; ``expired``, ``retention_not_established``, ``vendor_held_unavailable``,
  ``vendor_held_requested``, ``ui_only`` and ``not_collected`` apply only where no file holds it (a file that holds a
  moment shows it was retained, and collected, when that file was taken). A Finding without a code adds its
  qualifiers to whatever code the moment has;
- a moment that no file holds and no finding explains is ``not_collected``.

The cell's code is the first in ORDER over the moments of its span (a cell is only as good as its weakest part),
and its qualifiers, cause, evidence and claim tags are those of the moments with that code.

**Window.** case_window gives a case's incident window: from the declared incident start, else the earliest
requested start of its Microsoft 365 evidence, to the declared remediation time, else the latest collection time
of its Microsoft 365 evidence, naming the basis of each end (one of WINDOW_START_BASES and WINDOW_END_BASES; Window
refuses any other). Microsoft 365 evidence is the entries whose source type is one of
registry.m365_source_names() (the m365 pack's registered source types and the design's names not registered yet):
a SendGrid or ip-intel entry never moves the window. A case that states no time
for an end has none (WindowNotEvaluable). compute takes it when it is given no window.

**Deadlines.** Retention is an input (RetentionClass, Retention): the numbers and their claim tags come from the
pack's knowledge files, never from this module. A retention in years reads as at least 365 days a year and at most
a calendar year (read late, a calendar year from any time on 29 February, or on 1 March of that leap year, ends at
the end of 1 March of a year without 29 February, so that the latest reading never decreases), because the vendor
pages state "one year" without saying which: deadlines use the earliest reading, and ``expired`` only the latest
(expiry), the days between being ``retention_not_established``. Every clock is an argument: collection times
decide expiry, the time the command runs decides deadlines; nothing here reads the system clock.

**Result file.** write_result writes ``analysis/valkyrie/results/coverage-<time>.json`` through Case.guard_output,
with a pack's facts beside the cells when given, and refuses one that holds an address.

Pure Python: no DuckDB, no network.
"""

import calendar
import json
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from valkyrie_ir import __version__

FAMILIES = ("ual", "signin", "dir_audit", "trace", "snapshot")

# Every code, in precedence order; ORDER gives the order of the design's table (two codes share 6).
CODES = ("not_observable", "not_recording", "expired", "recording_not_established", "retention_not_established",
         "vendor_held_unavailable", "vendor_held_requested", "ui_only", "not_collected", "capped",
         "gap_unexplained", "covered")
ORDER = {"not_observable": 1, "not_recording": 2, "expired": 3, "recording_not_established": 4,
         "retention_not_established": 5, "vendor_held_unavailable": 6, "vendor_held_requested": 6, "ui_only": 7,
         "not_collected": 8, "capped": 9, "gap_unexplained": 10, "covered": 11}
_RANK = {c: i for i, c in enumerate(CODES)}
MEANINGS = {
    "not_observable": "the source never records this class for this principal set, or the export path cannot "
                      "return it",
    "not_recording": "the source was not recording",
    "expired": "the day was past retention at collection time",
    "recording_not_established": "whether the source was recording cannot be decided",
    "retention_not_established": "whether the day was still retained cannot be decided",
    "vendor_held_unavailable": "only the vendor holds it",
    "vendor_held_requested": "only the vendor holds it, and it was requested",
    "ui_only": "visible only in a portal",
    "not_collected": "retained at collection time, but in no collected file, or outside the filter",
    "capped": "inside a collected file whose cap_state is capped",
    "gap_unexplained": "inside a collected window, but the observed records stop or thin out without a cause the "
                       "case explains",
    "covered": "recording, retained, collected and not capped",
}

# The causes of each code, in the order a cell names the first of several.
CAUSES = {
    "not_observable": ("search_path_excludes", "at_identity_provider", "user_filter_excludes"),
    "not_recording": ("not_enabled_before_incident", "disabled_in_window", "license_excludes"),
    "not_collected": ("path_needs_premium_license",),
}
ALL_CAUSES = tuple(c for code in CODES for c in CAUSES.get(code, ()))

QUALIFIERS = ("completeness_mode_default", "collector_drops_silently", "collector_unknown", "filter_unrecorded",
              "cap_not_evaluable", "edge_heuristic", "stated_by_analyst", "vendor_incomplete", "time_zone_assumed")

# Where a finding's code applies (see the module docstring).
ALWAYS = frozenset({"not_observable", "not_recording", "recording_not_established"})
WHERE_HELD = frozenset({"gap_unexplained"})
WHERE_NOT_HELD = frozenset({"expired", "retention_not_established", "vendor_held_unavailable",
                            "vendor_held_requested", "ui_only", "not_collected"})
FILE_CODES = frozenset({"capped", "covered"})   # only files give these

PRINCIPAL_KINDS = ("tenant", "user_filter", "owner")
WINDOW_START_BASES = ("incident_start_declared", "earliest_requested_start")
WINDOW_END_BASES = ("remediated_utc_declared", "latest_collected_utc")
# The evidence entries whose times give the default window: Microsoft 365 entries (registry.m365_source_names)
# that hold records, read or only recognized.
WINDOW_ROLES = ("parsed", "recognized")

NO_DETECTIONS = (f"valkyrie-ir {__version__} runs no detections. Nothing here is a finding, and the absence of a "
                 "lead is not evidence that nothing happened.")
DEADLINE_NOTE = "Deadlines are computed against the time the command ran (computed_against_utc)."
RESULT_PREFIX = "coverage"
RESULT_SCHEMA = 1

_TOKEN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_CLASS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_MEMBER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_CLAIM = re.compile(r"^[A-F][0-9]{1,2}$")
_DECLARATION = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_US = timedelta(microseconds=1)


# ----- time ----------------------------------------------------------------------------------------------------

def utc(value) -> datetime:
    """An aware datetime in UTC, from an aware datetime or an ISO 8601 string with an offset or ``Z``. A time
    without an offset is refused: it cannot be placed in UTC."""
    if isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            value = datetime.fromisoformat(text)
        except ValueError:
            raise ValueError(f"not an ISO 8601 time: {value!r}") from None
    if not isinstance(value, datetime):
        raise TypeError(f"expected a datetime or an ISO 8601 string, not {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"a time without an offset cannot be placed in UTC: {value.isoformat()}")
    return value.astimezone(timezone.utc)


def iso(t: datetime) -> str:
    """``YYYY-MM-DDTHH:MM:SS[.ffffff]Z``."""
    t = utc(t)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + (f".{t.microsecond:06d}" if t.microsecond else "") + "Z"


def day_start(d: date) -> datetime:
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)


def _span(start, end, what: str) -> tuple[datetime, datetime]:
    s, e = utc(start), utc(end)
    if not s < e:
        raise ValueError(f"{what}: the span is empty or reversed ({iso(s)} to {iso(e)})")
    return s, e


def _days(start: datetime, end: datetime):
    """The UTC days that [start, end) touches."""
    d = start.date()
    last = (end - _US).date()
    while d <= last:
        yield d
        d += timedelta(days=1)


# ----- scope ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class PrincipalSet:
    """``tenant`` (no members), ``user_filter`` (the users of a recorded filter) or ``owner`` (the owner scope of a
    mailbox). Members are pseudonyms or keys: a value that looks like an address is refused."""
    kind: str = "tenant"
    members: tuple[str, ...] = ()

    def __post_init__(self):
        if self.kind not in PRINCIPAL_KINDS:
            raise ValueError(f"principal set kind {self.kind!r} is not one of {PRINCIPAL_KINDS}")
        members = tuple(sorted(set(self.members)))
        if self.kind == "tenant" and members:
            raise ValueError("a tenant principal set has no members")
        if self.kind != "tenant" and not members:
            raise ValueError(f"a {self.kind} principal set needs at least one member")
        for m in members:
            if not isinstance(m, str) or not _MEMBER.fullmatch(m):
                raise ValueError("a principal set member must be a pseudonym or key token (letters, digits, "
                                 "'.', '_', ':', '-'); an address or other text is refused")
        object.__setattr__(self, "members", members)

    def as_dict(self) -> dict:
        return {"kind": self.kind, "members": list(self.members)}


TENANT = PrincipalSet()


@dataclass(frozen=True)
class Scope:
    family: str
    path: str
    record_class: str
    principal_set: PrincipalSet = TENANT

    def __post_init__(self):
        if self.family not in FAMILIES:
            raise ValueError(f"family {self.family!r} is not one of {FAMILIES}")
        if not isinstance(self.path, str) or not _TOKEN.fullmatch(self.path):
            raise ValueError(f"path {self.path!r} is not a lower-case token")
        if not isinstance(self.record_class, str) or not _CLASS.fullmatch(self.record_class):
            raise ValueError(f"record class {self.record_class!r} is not a token")
        if not isinstance(self.principal_set, PrincipalSet):
            raise TypeError("principal_set must be a PrincipalSet")

    def key(self) -> tuple:
        return (self.family, self.path, self.record_class, self.principal_set.kind, self.principal_set.members)

    def as_dict(self) -> dict:
        return {"family": self.family, "path": self.path, "record_class": self.record_class,
                "principal_set": self.principal_set.as_dict()}


def _tags(tags, what: str) -> tuple[str, ...]:
    tags = tuple(sorted(set(tags)))
    for t in tags:
        if not isinstance(t, str) or not _CLAIM.fullmatch(t):
            raise ValueError(f"{what}: {t!r} is not a claim tag such as A1 or F10")
    return tags


def _qualifiers(qs, what: str) -> frozenset:
    qs = frozenset(qs)
    bad = sorted(q for q in qs if q not in QUALIFIERS)
    if bad:
        raise ValueError(f"{what}: unknown qualifier(s) {bad}")
    return qs


def _ids(ids, what: str) -> tuple[int, ...]:
    out = tuple(sorted(set(ids)))
    if any(isinstance(i, bool) or not isinstance(i, int) or i < 1 for i in out):
        raise ValueError(f"{what}: evidence ids are positive whole numbers")
    return out


@dataclass(frozen=True)
class FileSpan:
    """The span one evidence entry holds for one scope. ``capped`` when its cap_state is ``capped``; the span of a
    capped file is only what it holds (its first to its last record), never its requested window."""
    scope: Scope
    start: datetime
    end: datetime
    evidence_id: int
    capped: bool = False
    qualifiers: frozenset = frozenset()
    basis: tuple[str, ...] = ()

    def __post_init__(self):
        s, e = _span(self.start, self.end, f"evidence {self.evidence_id}")
        object.__setattr__(self, "start", s)
        object.__setattr__(self, "end", e)
        _ids((self.evidence_id,), "file span")
        if not isinstance(self.capped, bool):
            raise TypeError("capped must be true or false")
        object.__setattr__(self, "qualifiers", _qualifiers(self.qualifiers, f"evidence {self.evidence_id}"))
        object.__setattr__(self, "basis", _tags(self.basis, f"evidence {self.evidence_id}"))


@dataclass(frozen=True)
class Finding:
    """A rule's statement over a span of one scope: a code (with a cause of that code), or no code and only
    qualifiers. ``capped`` and ``covered`` come from files, never from a finding."""
    scope: Scope
    start: datetime
    end: datetime
    code: str | None
    cause: str | None = None
    qualifiers: frozenset = frozenset()
    evidence_ids: tuple[int, ...] = ()
    basis: tuple[str, ...] = ()
    declarations: tuple[str, ...] = ()

    def __post_init__(self):
        what = f"finding {self.code or 'qualifiers'}"
        s, e = _span(self.start, self.end, what)
        object.__setattr__(self, "start", s)
        object.__setattr__(self, "end", e)
        if self.code is not None and self.code not in CODES:
            raise ValueError(f"unknown coverage code {self.code!r}")
        if self.code in FILE_CODES:
            raise ValueError(f"{self.code!r} comes from files (FileSpan), not from a finding")
        if self.cause is not None and self.cause not in CAUSES.get(self.code, ()):
            raise ValueError(f"cause {self.cause!r} does not belong to code {self.code!r}")
        qs = _qualifiers(self.qualifiers, what)
        if self.code is None and not qs:
            raise ValueError("a finding without a code must add at least one qualifier")
        object.__setattr__(self, "qualifiers", qs)
        object.__setattr__(self, "evidence_ids", _ids(self.evidence_ids, what))
        object.__setattr__(self, "basis", _tags(self.basis, what))
        decl = tuple(sorted(set(self.declarations)))
        if any(not isinstance(d, str) or not _DECLARATION.fullmatch(d) for d in decl):
            raise ValueError(f"{what}: declaration names are lower-case identifiers")
        object.__setattr__(self, "declarations", decl)


# ----- retention -----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RetentionSegment:
    """The retention of records generated on or after ``since`` (None: from the start), in days or years."""
    since: date | None
    days: int | None = None
    years: int | None = None

    def __post_init__(self):
        if (self.days is None) == (self.years is None):
            raise ValueError("a retention segment states days or years, not both and not neither")
        n = self.days if self.days is not None else self.years
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("a retention period is a positive whole number")
        if self.since is not None and (isinstance(self.since, datetime) or not isinstance(self.since, date)):
            raise TypeError("since is a date")


def _late_years(t: datetime, years: int) -> datetime:
    """``t`` plus ``years`` calendar years, read late: a time on 29 February, or on 1 March of the same leap year,
    whose target year has no 29 February maps to the end of 1 March (23:59:59.999999) of the target year, so that
    the mapping never decreases (a later record never leaves retention before an earlier one)."""
    y = t.year + years
    if calendar.isleap(t.year) and not calendar.isleap(y) and (t.month, t.day) in ((2, 29), (3, 1)):
        return t.replace(year=y, month=3, day=1, hour=23, minute=59, second=59, microsecond=999999)
    return t.replace(year=y)


@dataclass(frozen=True)
class Retention:
    """How long a record stays, by the UTC date it was generated (segments in order of ``since``), with the claim
    tags of the statement."""
    segments: tuple[RetentionSegment, ...]
    basis: tuple[str, ...] = ()

    def __post_init__(self):
        segs = tuple(self.segments)
        if not segs or segs[0].since is not None:
            raise ValueError("the first retention segment starts with since=None")
        if any(s.since is None for s in segs[1:]):
            raise ValueError("only the first retention segment has since=None")
        if any(not a.since < b.since for a, b in zip(segs[1:], segs[2:])):
            raise ValueError("retention segments are in increasing order of since")
        object.__setattr__(self, "segments", segs)
        object.__setattr__(self, "basis", _tags(self.basis, "retention"))

    def segment(self, t: datetime) -> RetentionSegment:
        d = utc(t).date()
        seg = self.segments[0]
        for s in self.segments[1:]:
            if d >= s.since:
                seg = s
        return seg

    def bounds(self) -> list[datetime]:
        """The instants where one segment gives way to the next."""
        return [day_start(s.since) for s in self.segments[1:]]

    def earliest_end(self, t: datetime) -> datetime:
        """The earliest time a record generated at ``t`` may be gone."""
        t = utc(t)
        s = self.segment(t)
        return t + timedelta(days=s.days if s.days is not None else 365 * s.years)

    def latest_end(self, t: datetime) -> datetime:
        """The latest time a record generated at ``t`` may still be held."""
        t = utc(t)
        s = self.segment(t)
        if s.days is not None:
            return t + timedelta(days=s.days)
        return max(t + timedelta(days=365 * s.years), _late_years(t, s.years))


@dataclass(frozen=True)
class RetentionClass:
    """The retention of one family for one license class (a token such as ``entra_free``)."""
    family: str
    license_class: str
    retention: Retention

    def __post_init__(self):
        if self.family not in FAMILIES:
            raise ValueError(f"family {self.family!r} is not one of {FAMILIES}")
        if not isinstance(self.license_class, str) or not _TOKEN.fullmatch(self.license_class):
            raise ValueError(f"license class {self.license_class!r} is not a lower-case token")


def _first_reaching(fn, lo: datetime, hi: datetime, ref: datetime) -> datetime:
    """The first instant t in [lo, hi] with fn(t) >= ref, for fn non-decreasing on [lo, hi) (hi when none)."""
    if fn(lo) >= ref:
        return lo
    a, b = 0, (hi - lo) // _US
    if fn(lo + (b - 1) * _US) < ref:
        return hi
    while b - a > 1:      # fn(lo + a) < ref <= fn(lo + b)
        m = (a + b) // 2
        if fn(lo + m * _US) >= ref:
            b = m
        else:
            a = m
    return lo + b * _US


def expiry(scope: Scope, retention: Retention, collected_utc, start, end, *, evidence_ids=(),
           declarations=()) -> list[Finding]:
    """Findings over [start, end) of ``scope`` for records that collection at ``collected_utc`` could no longer
    reach: ``expired`` where every reading of the retention had run out (a record generated at t is gone once
    collected_utc > latest_end(t); at latest_end(t) itself it is still held), ``retention_not_established`` where
    only some readings had. Combined with
    files, they apply only where no file holds the moment."""
    start, end = _span(start, end, "expiry")
    ref = utc(collected_utc)
    out: list[Finding] = []
    cuts = [start] + [b for b in retention.bounds() if start < b < end] + [end]
    for lo, hi in zip(cuts, cuts[1:]):
        gone = _first_reaching(retention.latest_end, lo, hi, ref)
        maybe = _first_reaching(retention.earliest_end, lo, hi, ref)
        if lo < gone:
            out.append(Finding(scope, lo, gone, "expired", evidence_ids=evidence_ids, basis=retention.basis,
                               declarations=declarations))
        if gone < maybe:
            out.append(Finding(scope, gone, maybe, "retention_not_established", evidence_ids=evidence_ids,
                               basis=retention.basis, declarations=declarations))
    return out


# ----- rules and their combination -----------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    """What a pack contributes: file spans, findings (which name the declarations they used), scopes to evaluate
    even where nothing else names them, and retention classes for the deadlines."""
    name: str
    files: tuple[FileSpan, ...] = ()
    findings: tuple[Finding, ...] = ()
    scopes: tuple[Scope, ...] = ()
    retentions: tuple[RetentionClass, ...] = ()


@dataclass(frozen=True)
class Window:
    """The incident window [start, end) the cells and deadlines cover, with the basis of each end."""
    start: datetime
    end: datetime
    start_basis: str
    end_basis: str

    def __post_init__(self):
        s, e = _span(self.start, self.end, "window")
        object.__setattr__(self, "start", s)
        object.__setattr__(self, "end", e)
        if self.start_basis not in WINDOW_START_BASES:
            raise ValueError(f"window start basis {self.start_basis!r} is not one of {WINDOW_START_BASES}")
        if self.end_basis not in WINDOW_END_BASES:
            raise ValueError(f"window end basis {self.end_basis!r} is not one of {WINDOW_END_BASES}")

    def as_dict(self) -> dict:
        return {"start_utc": iso(self.start), "end_utc": iso(self.end), "start_basis": self.start_basis,
                "end_basis": self.end_basis}


class WindowNotEvaluable(ValueError):
    """The case states no time an end of the incident window can be taken from."""


def case_window(data: dict) -> Window:
    """The incident window of a case (case.json as read), with the basis of each end. It starts at the declared
    incident start (``m365 declare --incident-start``, basis ``incident_start_declared``), else at the earliest
    ``requested_start`` of the Microsoft 365 evidence entries (``source_type`` one of
    registry.m365_source_names()) of WINDOW_ROLES (``earliest_requested_start``); entries of other source types,
    and entries without a source type, are not read. It ends at the
    declared remediation time (``m365 declare --remediated-utc``, ``remediated_utc_declared``), else at the latest
    ``collected_utc`` of those entries (``latest_collected_utc``). The statements in force are the latest of each
    (valkyrie_ir.declarations.current). Raises WindowNotEvaluable when an end has no such time, never taking the
    time the command runs in its place."""
    from valkyrie_ir import declarations, registry

    stated = declarations.current(data)
    entries = [e for e in data.get("evidence") or [] if isinstance(e, dict) and e.get("role") in WINDOW_ROLES
               and e.get("source_type") in registry.m365_source_names()]

    def times(key):
        return [utc(e[key]) for e in entries if isinstance(e.get(key), str) and e[key]]
    if "incident_start" in stated:
        start, start_basis = utc(stated["incident_start"]["value"]), "incident_start_declared"
    else:
        starts = times("requested_start")
        if not starts:
            raise WindowNotEvaluable("the incident window has no start: no incident start is declared (m365 declare "
                                     "--incident-start) and no Microsoft 365 evidence entry states a requested start")
        start, start_basis = min(starts), "earliest_requested_start"
    if "remediated_utc" in stated:
        end, end_basis = utc(stated["remediated_utc"]["value"]), "remediated_utc_declared"
    else:
        ends = times("collected_utc")
        if not ends:
            raise WindowNotEvaluable("the incident window has no end: no remediation time is declared (m365 declare "
                                     "--remediated-utc) and no Microsoft 365 evidence entry states a collection time "
                                     "(--collected-utc)")
        end, end_basis = max(ends), "latest_collected_utc"
    if not start < end:
        raise WindowNotEvaluable(f"the incident window is empty or reversed: it starts at {iso(start)} "
                                 f"({start_basis}) and ends at {iso(end)} ({end_basis})")
    return Window(start, end, start_basis, end_basis)


def _moment(t0, t1, files, findings):
    """(code, cause set, qualifiers, evidence ids, claim tags) of the moment [t0, t1)."""
    held = [f for f in files if f.start <= t0 and f.end >= t1]
    found = [f for f in findings if f.start <= t0 and f.end >= t1]
    cands: dict[str, list] = {}
    for f in found:
        if f.code is None:
            continue
        if f.code in ALWAYS or (f.code in WHERE_HELD and held) or (f.code in WHERE_NOT_HELD and not held):
            cands.setdefault(f.code, []).append(f)
    if held:
        uncapped = [f for f in held if not f.capped]
        cands["covered" if uncapped else "capped"] = uncapped or held
    elif not any(c in WHERE_NOT_HELD for c in cands):
        cands["not_collected"] = []
    code = min(cands, key=_RANK.__getitem__)
    items = cands[code]
    adds = [f for f in found if f.code is None]
    extra = frozenset().union(*(f.qualifiers for f in adds))
    decl = {d for f in adds for d in f.declarations}
    if code in FILE_CODES:
        quals = frozenset.intersection(*(f.qualifiers for f in items)) | extra
        return code, set(), quals, {f.evidence_id for f in items}, {t for f in items for t in f.basis}, decl
    quals = frozenset().union(*(f.qualifiers for f in items)) | extra
    return (code, {f.cause for f in items if f.cause}, quals, {i for f in items for i in f.evidence_ids},
            {t for f in items for t in f.basis}, decl | {d for f in items for d in f.declarations})


def _cell(scope: Scope, day: date, span: tuple[datetime, datetime], files, findings) -> tuple[dict, set]:
    s, e = span
    cuts = sorted({s, e} | {t for x in (*files, *findings) for t in (x.start, x.end) if s < t < e})
    moments = [_moment(a, b, files, findings) for a, b in zip(cuts, cuts[1:])]
    code = min((m[0] for m in moments), key=_RANK.__getitem__)
    chosen = [m for m in moments if m[0] == code]
    causes = set().union(*(m[1] for m in chosen))
    cause = next((c for c in CAUSES.get(code, ()) if c in causes), None)
    cell = scope.as_dict()
    cell.update(day=day.isoformat(), span={"start_utc": iso(s), "end_utc": iso(e)}, code=code, cause=cause,
                qualifiers=sorted(frozenset().union(*(m[2] for m in chosen)), key=QUALIFIERS.index),
                evidence_ids=sorted(set().union(*(m[3] for m in chosen))),
                basis=sorted(set().union(*(m[4] for m in chosen))))
    return cell, set().union(*(m[5] for m in chosen))


def combine(rules, window: Window) -> list[dict]:
    """The coverage cells over ``window`` of every scope that a rule names (by a file, a finding or a scope), one
    per scope and UTC day, in scope then day order. The first and last day of a window that starts or ends inside
    a day are judged over the part inside the window (``span``)."""
    return _combine(rules, window)[0]


def _combine(rules, window: Window) -> tuple[list[dict], list[str]]:
    files: dict[tuple, list] = {}
    found: dict[tuple, list] = {}
    scopes: dict[tuple, Scope] = {}
    for r in rules:
        for f in r.files:
            files.setdefault(f.scope.key(), []).append(f)
            scopes[f.scope.key()] = f.scope
        for f in r.findings:
            found.setdefault(f.scope.key(), []).append(f)
            scopes[f.scope.key()] = f.scope
        for s in r.scopes:
            scopes[s.key()] = s
    cells = []
    used: set = set()
    for key in sorted(scopes):
        scope = scopes[key]
        fs = [f for f in files.get(key, ()) if f.end > window.start and f.start < window.end]
        ns = [f for f in found.get(key, ()) if f.end > window.start and f.start < window.end]
        for d in _days(window.start, window.end):
            s = max(window.start, day_start(d))
            e = min(window.end, day_start(d + timedelta(days=1)))
            dfs = [f for f in fs if f.end > s and f.start < e]
            dns = [f for f in ns if f.end > s and f.start < e]
            cell, decl = _cell(scope, d, (s, e), dfs, dns)
            cells.append(cell)
            used |= decl
    return cells, sorted(used)


# ----- deadlines -----------------------------------------------------------------------------------------------

def deadlines(retentions, window: Window, now) -> list[dict]:
    """For each family and license class: the date each part of ``window`` leaves retention. A part is the stretch
    of the window under one retention segment; ``leaves_from_utc`` is when its first records may be gone (the
    earliest reading of its retention from the part's start), ``gone_by_utc`` when the last are gone under every
    reading (from the part's end). ``state`` compares them with ``now``, the time the command runs: ``ahead``
    until ``leaves_from_utc`` (a record is still held at the instant its retention ends, as in expiry),
    ``leaving`` after it, ``passed`` from ``gone_by_utc``."""
    now = utc(now)
    out = []
    seen = set()
    for rc in retentions:
        key = (rc.family, rc.license_class)
        if key in seen:
            raise ValueError(f"retention for family {rc.family!r} and license class {rc.license_class!r} is "
                             "stated twice")
        seen.add(key)
        r = rc.retention
        cuts = [window.start] + [b for b in r.bounds() if window.start < b < window.end] + [window.end]
        parts = []
        for lo, hi in zip(cuts, cuts[1:]):
            seg = r.segment(lo)
            first = r.earliest_end(lo)
            last = r.latest_end(hi - _US) + _US
            state = "passed" if now >= last else "leaving" if now > first else "ahead"
            part = {"from_utc": iso(lo), "to_utc": iso(hi),
                    "retention": {"days": seg.days} if seg.days is not None else {"years": seg.years},
                    "leaves_from_utc": iso(first), "gone_by_utc": iso(last), "state": state}
            if state == "ahead":
                part["whole_days_left"] = (first - now) // timedelta(days=1)
            parts.append(part)
        out.append({"family": rc.family, "license_class": rc.license_class, "basis": list(r.basis),
                    "deadline_utc": iso(min(utc(p["leaves_from_utc"]) for p in parts)), "parts": parts})
    out.sort(key=lambda d: (FAMILIES.index(d["family"]), d["license_class"]))
    return out


# ----- the whole -----------------------------------------------------------------------------------------------

@dataclass
class Coverage:
    cells: list = field(default_factory=list)
    deadlines: list = field(default_factory=list)
    declarations_used: list = field(default_factory=list)
    window: Window | None = None
    computed_against_utc: datetime | None = None

    def status(self) -> str:
        """``not_evaluable`` when there are no cells (nothing was assessed: never read as covered),
        ``covered`` when every cell is covered without qualifiers, ``covered_with_limits`` when every cell is
        covered and some carry qualifiers, else ``not_covered``."""
        if not self.cells:
            return "not_evaluable"
        if any(c["code"] != "covered" for c in self.cells):
            return "not_covered"
        return "covered_with_limits" if any(c["qualifiers"] for c in self.cells) else "covered"


def assess(rules, window: Window, now) -> Coverage:
    """Combine ``rules`` over ``window``; deadlines against ``now``."""
    rules = list(rules)
    cells, used = _combine(rules, window)
    return Coverage(cells=cells, deadlines=deadlines([rc for r in rules for rc in r.retentions], window, now),
                    declarations_used=used, window=window, computed_against_utc=utc(now))


def _takes_window(fn) -> bool:
    import inspect
    try:
        return "window" in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False


def pack_rules(case, con, window: Window | None = None) -> list[Rule]:
    """The rules of every pack whose interface module defines ``coverage_rules(case, con)``, in pack order. A hook
    that takes ``window`` is given the window the rules are combined over, so that its statements (retention,
    recording) cover all of it and no moment outside the case's own window reads ``not_collected`` for want of
    one."""
    from valkyrie_ir import registry
    out: list[Rule] = []
    for p in registry.PACKS:
        fn = getattr(registry.pack_module(p), "coverage_rules", None)
        if fn is not None:
            out.extend(fn(case, con, window=window) if window is not None and _takes_window(fn) else fn(case, con))
    return out


def compute(case, con, window: Window | None, now) -> Coverage:
    """The coverage of ``case``: every pack's rules combined over ``window``, deadlines against ``now``. Without a
    window, the case's incident window (case_window: the declared times, else the times of its Microsoft 365
    evidence)."""
    if window is None:
        window = case_window(case.data)
    return assess(pack_rules(case, con, window), window, now)


# ----- reading cells -------------------------------------------------------------------------------------------

def describe(cell: dict) -> str:
    """``covered``, ``covered, with limits (q, ...)``, or the code with its cause and qualifiers."""
    quals = ", ".join(cell["qualifiers"])
    if cell["code"] == "covered":
        return "covered" + (f", with limits ({quals})" if quals else "")
    return (cell["code"] + (f" ({cell['cause']})" if cell.get("cause") else "")
            + (f"; qualifiers: {quals}" if quals else ""))


def query_answer(cell: dict, count) -> dict:
    """What a query over ``cell`` answers for ``count`` records found. Nothing found over a ``covered`` cell is
    ``logged_none_found`` ("none found", with limits when the cell has qualifiers); over any other cell the answer
    is the cell's code, never "none". A count over a cell that is not covered carries the code. A query that could
    not run has no count: None is refused, never read as zero."""
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise ValueError("count is a whole number of records found; a query that could not run has no count")
    code, quals = cell["code"], list(cell["qualifiers"])
    out = {"code": code, "qualifiers": quals, "count": count}
    if code == "covered":
        out["answer"] = "found" if count else "logged_none_found"
        text = f"{count} found" if count else "none found"
        out["text"] = text + (f", with limits ({', '.join(quals)})" if quals else "")
    elif count:
        out["answer"] = "found"
        out["text"] = f"{count} found; coverage {describe(cell)}"
    else:
        out["answer"] = code
        out["text"] = f"not evaluable: {describe(cell)}"
    return out


# ----- the result file -----------------------------------------------------------------------------------------

def result_document(cov: Coverage, stamp: str, extra: dict | None = None) -> dict:
    """The result file's document; ``extra`` (a pack's facts beside the cells) is added under its own keys, which
    must not be the document's."""
    doc = {
        "kind": "coverage", "schema_version": RESULT_SCHEMA, "tool_version": __version__, "generated_utc": stamp,
        "banner": NO_DETECTIONS,
        "computed_against_utc": iso(cov.computed_against_utc) if cov.computed_against_utc else None,
        "deadline_note": DEADLINE_NOTE,
        "window": cov.window.as_dict() if cov.window else None,
        "status": cov.status(),
        "codes": [{"code": c, "order": ORDER[c], "meaning": MEANINGS[c]} for c in CODES],
        "cells": cov.cells, "deadlines": cov.deadlines, "declarations_used": cov.declarations_used,
    }
    for k, v in (extra or {}).items():
        if k in doc:
            raise ValueError(f"the result document already has the key {k!r}")
        doc[k] = v
    return doc


def write_result(case, cov: Coverage, stamp: str, extra: dict | None = None, transform=None):
    """Write ``analysis/valkyrie/results/coverage-<stamp>.json`` (``_02`` and on when the name is taken) through
    Case.guard_output, and return its path. ``transform`` (a pack's identity gate) is applied to the document before
    it is serialized. A document that holds ``@`` (an address) is refused before anything is written."""
    from valkyrie_ir.case import CaseError
    if not re.fullmatch(r"^[0-9]{8}T[0-9]{6}Z$", stamp):
        raise ValueError("stamp is YYYYMMDDTHHMMSSZ")
    doc = result_document(cov, stamp, extra)
    if transform is not None:
        doc = transform(doc)
    text = json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
    if "@" in text:
        raise CaseError("refusing to write the coverage result: it holds an '@' (an address); principal sets "
                        "carry pseudonyms")
    for n in range(1, 1000):
        sfx = "" if n == 1 else f"_{n:02d}"
        path = case.results_dir / f"{RESULT_PREFIX}-{stamp}{sfx}.json"
        if not os.path.lexists(path):
            break
    else:
        raise CaseError(f"too many coverage results named {RESULT_PREFIX}-{stamp}; wait a second and run again")
    target = case.guard_output(path)
    with open(target, "x", encoding="utf-8") as f:
        f.write(text)
    return target
