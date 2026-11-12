"""Snapshots of configuration and inventory for every pack: the state at collection time and the differences between
two snapshots (design section 6.8).

Generalized from the SendGrid configuration pack (``sendgrid/config/state.py``), which keeps its own copy until it
moves onto this library under the byte-identical test of the released case. A pack declares its kinds as
SnapshotKind values; this module knows no kind.

- A snapshot is every file intaken with one snapshot label (``--snapshot``; by default the file's
  ``--collected-utc``, which is required) and view (a pack's own scope, such as an account a response was pulled on
  behalf of; None where a pack has none) (``label``, ``group``).
- Each response is a dict with ``evidence_id``, ``kind``, ``snapshot``, ``view``, ``collected_utc``, ``date_utc``
  (the response's own time, or None), ``failed``, ``records_rejected`` and whatever the pack's completeness rule
  reads (its request or command line and paging facts). Each object is a dict with ``evidence_id``, ``ordinal``,
  ``record_id``, ``kind``, ``object_key``, ``attrs``, ``time_basis``, ``date_utc``, ``collected_utc``,
  ``snapshot``, ``view`` and one value per time field of its kind.
- Completeness per kind and snapshot (``completeness``): ``complete``, ``incomplete`` or ``not_evaluable``, from the
  pack's rule, made ``incomplete`` whatever the rule says when an element of a successful response was rejected at
  intake or when the responses were collected further apart than one snapshot may span.
- The copies of one object within a snapshot merge into one (``merge``); copies that differ are listed in
  ``differs``. An object whose time fields hold no value is "time unknown" (``time_state``).
- Differences between the snapshots of a view, per kind (``differences``): ``added``, ``removed``, ``changed``
  (field by field, over the kind's compared fields), or ``not comparable`` with the reason (a snapshot in which the
  kind is not complete). Each snapshot is compared with the latest earlier snapshot in which the kind was complete,
  so that a snapshot between them that pulled it in part never hides a change.

Pure Python, no DuckDB. Times are datetime values (naive, UTC) as the store gives them.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

COMPLETE, INCOMPLETE, NOT_EVALUABLE = "complete", "incomplete", "not_evaluable"
STATES = (COMPLETE, INCOMPLETE, NOT_EVALUABLE)
NOT_PULLED = "not pulled"
TIME_UNKNOWN = "time unknown"
REJECTED = "an element of its responses was rejected at intake, so the objects it holds are a lower bound"
MIXED = "its responses were collected at different times under one snapshot label, so they are not one state"
CHANGES = ("added", "removed", "changed", "not comparable")


def _no_rule(responses: list[dict]) -> tuple[str, str]:
    return NOT_EVALUABLE, "no completeness rule is declared for this kind"


@dataclass(frozen=True)
class SnapshotKind:
    """A kind of snapshot object as a pack declares it. ``request_patterns``: the request or command lines its
    responses answer; ``key_fields``: the attributes that make an object's key; ``time_fields``: the time values of
    an object (each a key of the object dict); ``compared_fields``: the attributes a difference reads (None: every
    attribute except ``ignored_fields``); ``personal_fields``: attributes that hold personal data, read only by the
    restricted folder; ``completeness_rule(responses) -> (state, reason)``: the state of the kind in one snapshot
    from its responses (pages, cursors, counts at a page cap). ``lean``: copies of one object may each lack fields
    (a list that gives fewer fields than a detail), so a missing field is unknown, never a difference."""
    kind: str
    request_patterns: tuple[str, ...]
    key_fields: tuple[str, ...]
    time_fields: tuple[str, ...]
    compared_fields: tuple[str, ...] | None
    personal_fields: tuple[str, ...]
    completeness_rule: Callable[[list[dict]], tuple[str, str]] = field(default=_no_rule, compare=False)
    ignored_fields: tuple[str, ...] = ()
    lean: bool = False

    def __post_init__(self):
        if not isinstance(self.kind, str) or not self.kind:
            raise ValueError("a snapshot kind has a name")
        if not self.key_fields:
            raise ValueError(f"snapshot kind {self.kind!r} declares no key fields")
        overlap = set(self.compared_fields or ()) & set(self.ignored_fields)
        if overlap:
            raise ValueError(f"snapshot kind {self.kind!r}: {sorted(overlap)} both compared and ignored")


def iso(dt) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(dt, datetime) else dt


def label(entry: dict) -> str | None:
    """The snapshot label of an evidence entry: its ``snapshot``, else its ``collected_utc``."""
    return entry.get("snapshot") or entry.get("collected_utc")


# ----- snapshots and completeness ---------------------------------------------------------------------------------

def group(responses: list[dict], span_s: float, collect: dict[str, str] | None = None) -> list[dict]:
    """One dict per (snapshot, view), in collection order: ``snapshot``, ``view``, ``collected`` and ``dates`` (the
    values of the responses), a set per ``collect`` item (name: the response key whose values it gathers),
    ``evidence_ids``, ``responses``, ``collected_first``, ``collected_last``, ``mixed_times`` (collected further
    apart than ``span_s`` seconds), ``date_first`` and ``date_last``."""
    collect = collect or {}
    by: dict[tuple, dict] = {}
    for r in responses:
        s = by.get((r["snapshot"], r["view"]))
        if s is None:
            s = by[(r["snapshot"], r["view"])] = {"snapshot": r["snapshot"], "view": r["view"], "collected": [],
                                                   "dates": [], **{k: set() for k in collect},
                                                   "evidence_ids": set(), "responses": []}
        s["collected"].append(r["collected_utc"])
        if r["date_utc"]:
            s["dates"].append(r["date_utc"])
        for name, key in collect.items():
            if r.get(key):
                s[name].add(r[key])
        s["evidence_ids"].add(r["evidence_id"])
        s["responses"].append(r)
    out = []
    for s in by.values():
        col = [c for c in s["collected"] if c]
        s["collected_first"], s["collected_last"] = (min(col), max(col)) if col else (None, None)
        s["mixed_times"] = bool(col) and (max(col) - min(col)).total_seconds() > span_s
        s["date_first"], s["date_last"] = (min(s["dates"]), max(s["dates"])) if s["dates"] else (None, None)
        s["evidence_ids"] = sorted(s["evidence_ids"])
        out.append(s)
    out.sort(key=lambda s: (s["collected_first"] or datetime.max, str(s["snapshot"]), str(s["view"])))
    return out


def mixed(responses: list[dict], span_s: float) -> tuple | None:
    """(first, last) collection time of responses collected further apart than ``span_s``, else None."""
    ts = [r["collected_utc"] for r in responses if r.get("collected_utc")]
    if ts and (max(ts) - min(ts)).total_seconds() > span_s:
        return min(ts), max(ts)
    return None


def completeness(kind: SnapshotKind, responses: list[dict], span_s: float) -> dict:
    """The state of one kind in one snapshot: {kind, state, reason, responses, failed, rejected}. No response:
    ``not pulled`` (the kind is not in the snapshot; never complete and empty). Otherwise the kind's rule, then
    ``incomplete`` when an element of a successful response was rejected or the successful responses were collected
    further apart than ``span_s``; the reasons are joined."""
    ok = [r for r in responses if not r.get("failed")]
    out = {"kind": kind.kind, "responses": len(responses), "failed": len(responses) - len(ok),
           "rejected": sum(int(r.get("records_rejected") or 0) for r in ok)}
    if not responses:
        return {**out, "state": NOT_PULLED, "reason": "no response in this snapshot"}
    state, reason = kind.completeness_rule(responses)
    if state not in STATES:
        raise ValueError(f"the completeness rule of {kind.kind!r} gave {state!r}, not one of {STATES}")
    why = ([REJECTED] if out["rejected"] else []) + ([MIXED] if mixed(ok, span_s) else [])
    if why:
        state, reason = INCOMPLETE, "; ".join(why + ([reason] if reason else []))
    return {**out, "state": state, "reason": reason}


# ----- state ------------------------------------------------------------------------------------------------------

def _copy_order(o: dict):
    return (o["date_utc"] or o["collected_utc"] or datetime.min, o["evidence_id"], o["ordinal"])


def merge(copies: list[dict], kind: SnapshotKind) -> dict:
    """One object from its copies within a snapshot: each field from the latest copy (by response time, else
    collection time, then evidence and position) that has it; with ``kind.lean`` a copy's None never replaces a
    value. A field whose copies hold different values (other than ``kind.ignored_fields``) is listed in
    ``differs``."""
    copies = sorted(copies, key=_copy_order)
    last = copies[-1]
    attrs: dict = {}
    differs: list[str] = []
    for k in list(dict.fromkeys(k for c in copies for k in c["attrs"])):
        vals = [c["attrs"].get(k) for c in copies if k in c["attrs"]]
        if kind.lean:
            vals = [v for v in vals if v is not None] or [None]
        uniq = []
        for v in vals:
            if v not in uniq:
                uniq.append(v)
        if len(uniq) > 1 and k not in kind.ignored_fields:
            differs.append(k)
        attrs[k] = vals[-1]
    times = {}
    for c in kind.time_fields:
        vals = [x[c] for x in copies if x[c] is not None]
        if len(set(vals)) > 1:
            differs.append(c)
        times[c] = vals[-1] if vals else None
    return {"kind": last["kind"], "key": last["object_key"], "attrs": attrs, "times": times,
            "basis": last["time_basis"], "record_id": last["record_id"],
            "record_ids": [c["record_id"] for c in copies], "evidence_id": last["evidence_id"],
            "copies": len(copies), "differs": differs, "snapshot": last["snapshot"], "view": last["view"],
            "collected_utc": last["collected_utc"]}


def states(objects: list[dict], kind_of: Callable[[str], SnapshotKind]) -> dict[tuple, dict[str, dict[str, dict]]]:
    """{(snapshot, view): {kind: {object_key: merged object}}}."""
    groups: dict[tuple, dict[str, dict[str, list]]] = {}
    for o in objects:
        groups.setdefault((o["snapshot"], o["view"]), {}).setdefault(o["kind"], {}).setdefault(
            o["object_key"], []).append(o)
    return {sv: {k: {key: merge(cs, kind_of(k)) for key, cs in objs.items()} for k, objs in kinds.items()}
            for sv, kinds in groups.items()}


def time_state(obj: dict) -> str | None:
    """TIME_UNKNOWN for a merged object none of whose time fields holds a value, else None."""
    return TIME_UNKNOWN if not any(v is not None for v in obj["times"].values()) else None


# ----- differences ----------------------------------------------------------------------------------------------------

def diff_fields(a: dict, b: dict, kind: SnapshotKind) -> list[tuple[str, object, object]]:
    """The fields of two merged objects that differ: (field, old, new), the attributes first (the compared fields,
    else every one but the ignored fields; with ``kind.lean`` a field one side lacks is not compared), then the time
    fields as ISO 8601 text."""
    out = []
    for k in list(dict.fromkeys(list(a["attrs"]) + list(b["attrs"]))):
        if k in kind.ignored_fields or (kind.compared_fields is not None and k not in kind.compared_fields):
            continue
        if kind.lean and (a["attrs"].get(k) is None or b["attrs"].get(k) is None):
            continue
        if a["attrs"].get(k) != b["attrs"].get(k):
            out.append((k, a["attrs"].get(k), b["attrs"].get(k)))
    for c in kind.time_fields:
        if a["times"].get(c) != b["times"].get(c):
            out.append((c, iso(a["times"].get(c)), iso(b["times"].get(c))))
    return out


def changed_rows(base: dict, key, x: dict, y: dict, kind: SnapshotKind) -> list[dict]:
    """One 'changed' row per field that differs between two merged copies of one object."""
    return [{**base, "key": key, "change": "changed", "field": f, "old": old, "new": new,
             "record_id_old": x["record_id"], "record_id_new": y["record_id"]}
            for f, old, new in diff_fields(x, y, kind)]


def set_changes(base: dict, a: dict, b: dict, changed: Callable[[object, dict, dict], list[dict]]) -> list[dict]:
    """The objects added and removed, and ``changed(key, old object, new object)`` for those in both, from ``a``
    to ``b`` (two complete sets, keyed by object key)."""
    out = []
    for key in sorted(set(b) - set(a), key=str):
        out.append({**base, "key": key, "change": "added", "field": None, "old": None, "new": None,
                    "record_id_old": None, "record_id_new": b[key]["record_id"]})
    for key in sorted(set(a) - set(b), key=str):
        out.append({**base, "key": key, "change": "removed", "field": None, "old": None, "new": None,
                    "record_id_old": a[key]["record_id"], "record_id_new": None})
    for key in sorted(set(a) & set(b), key=str):
        out += changed(key, a[key], b[key])
    return out


def differences(snaps: list[dict], st: dict, kinds: dict[str, SnapshotKind]) -> list[dict]:
    """Changes between the snapshots of each view, per kind of ``kinds``. ``snaps`` are group() results in
    collection order with ``kinds``: {kind: completeness()} added. A snapshot in which the kind is complete is
    compared with the latest earlier snapshot of the view in which it was complete, so that a snapshot between them
    that pulled it in part never hides a change. A snapshot that holds the kind but not completely reads 'not
    comparable' against that snapshot (or, before any, the snapshot before it), and so do snapshots after the last
    one that held the kind, with the states that prevent the comparison. Rows: from_snapshot, to_snapshot, view,
    kind, key, change, field, old, new, reason, record_id_old, record_id_new."""
    out = []
    views: dict = {}
    for s in snaps:
        views.setdefault(s["view"], []).append(s)
    for view, ss in views.items():
        for k in sorted({k for s in ss for k in s["kinds"]} & set(kinds)):
            base = held = None
            for j, s in enumerate(ss):
                state = _state(s, k)
                if state == COMPLETE:
                    if base is not None:
                        out += _pair(ss, st, view, kinds[k], base, j)
                    base = held = j
                elif state != NOT_PULLED:
                    i = base if base is not None else (j - 1 if j else None)
                    if i is not None:
                        out.append(_not_comparable(ss, view, k, i, j))
                    held = j
            if held is not None and held < len(ss) - 1:
                out.append(_not_comparable(ss, view, k, held, len(ss) - 1))
    return out


def _state(s: dict, k: str) -> str:
    c = s["kinds"].get(k)
    return c["state"] if c else NOT_PULLED


def _base(ss, view, k, i, j) -> dict:
    return {"from_snapshot": ss[i]["snapshot"], "to_snapshot": ss[j]["snapshot"], "view": view, "kind": k}


def _pair(ss, st, view, kind: SnapshotKind, i, j) -> list[dict]:
    base = {**_base(ss, view, kind.kind, i, j), "reason": None}
    a = st.get((ss[i]["snapshot"], view), {}).get(kind.kind, {})
    b = st.get((ss[j]["snapshot"], view), {}).get(kind.kind, {})
    return set_changes(base, a, b, lambda key, x, y: changed_rows(base, key, x, y, kind))


def _not_comparable(ss, view, k, i, j) -> dict:
    reason = "; ".join(f"{_state(ss[x], k)} in {ss[x]['snapshot']}" for x in sorted({i, *range(i + 1, j + 1)})
                       if _state(ss[x], k) != COMPLETE)
    return {**_base(ss, view, k, i, j), "key": None, "change": "not comparable", "field": None, "old": None,
            "new": None, "reason": reason, "record_id_old": None, "record_id_new": None}
