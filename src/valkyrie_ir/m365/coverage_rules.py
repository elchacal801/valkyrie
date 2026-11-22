"""The coverage rules of the Microsoft 365 pack (design sections 3 and 6.5): what each source type's evidence entries,
the coverage-input snapshots and the analyst's declarations say about every cell of the incident window, as
valkyrie_ir.coverage rules (``rules``), with the facts ``m365 coverage`` prints beside the cells (``assess``).

**Scopes.** One per family, export path, record class and principal set:

- ``ual``: the path is the collector of the entry's shape (``search-unifiedauditlog``, ``purview-portal``,
  ``mgmt-activity-api``, ``graph-auditlogquery``); ``any`` for the tenant when the case holds no tenant-wide UAL
  file (no UAL file, or only filtered ones). Record classes: ``all``
  (every record type); ``security.rt<type>`` for each security record type whose absence is not evaluable or
  excluded by the license (valkyrie_ir.m365.licenses.coverage_findings); ``mailbox.non_e5_users`` (the mailbox
  actions of users without an E5-class license) on the three search paths of [B9] (Purview portal,
  ``Search-UnifiedAuditLog``, Management Activity API), unless the license snapshots show every user as
  ``e5_class_user``. The classes beyond ``all`` belong to the tenant principal set of a path that holds a tenant-wide
  file (or ``any``).
- ``signin``: the path is ``graph-<api version>`` of a Graph list entry, or ``graph`` for the tenant when the case
  holds no tenant-wide one;
  classes ``interactive``, ``non_interactive``, ``service_principal``, ``managed_identity``. A list file holds the
  ``interactive`` class (the beta list returns only interactive sign-ins without a ``signInEventTypes`` filter, and
  the v1.0 list page names interactive and successful federated sign-ins as included: ``graph.signin-list-v1-scope``,
  shown as a label), and, when a ``signInEventTypes`` filter is recorded, the kinds its records hold.
- ``dir_audit``: path as for sign-ins, class ``all``.
- ``trace``: the path is the entry's collector (``eac``), ``any`` without one; class ``messages``.
- A snapshot covers no day (it is the state at collection): its kinds feed the findings and are listed beside the
  cells.

**Principal sets.** ``tenant``, unless the entry records a filter (``--filter``, a ``$filter`` of its request line, or
the filters of an ``auditLogQuery`` object): then the file holds only what its filter selected, which is not read
here, and its cells are those of the principal set ``user_filter`` with the member ``filter.e<evidence id>``, never
the tenant's [B11]. A UAL entry whose filter the analyst states is a user filter (``intake --user-filter``, recorded
as ``filter_kind`` ``user``, Q39) also has, in that principal set, the record class ``mailbox.shared_and_delegate``:
``not_observable`` over the whole window with the qualifier ``stated_by_analyst`` and the claim tag B11, since a search
filtered on users returns no activity performed in a shared mailbox and no delegate activity; its cause is
``user_filter_excludes`` (Q57).

**Per-user principal sets** (Q43, Q56): each user of the ``graph.user_licenses`` snapshot has the principal set
``owner`` whose member is the user's pseudonym (valkyrie_ir.pseudonyms, class ``user``, of the user principal name, or
of ``object:<object id>`` without one) under the case's key, on every tenant path of the UAL in the record class
``all``. It holds what the path's tenant-wide files hold, and its retention is the user's own class
(valkyrie_ir.m365.licenses.user_retention: Audit (Standard), or one year for an E5-class user; both bounds when not
established). The rules never make the key: without one (``m365 coverage`` and ``m365 report`` make it before they
compute) no owner set is built and the facts say why (``principals_not_built``). Two users whose pseudonyms would be
one refuse the cells (pseudonyms.PseudonymError). The per-user cells are bounded (Q70): when users x tenant UAL paths
x days of the window would exceed OWNER_CELL_LIMIT, no owner set is built, the facts say why and give the counts
(``principals_not_built``, ``principals_limit``), and the status can no longer be ``covered`` (valkyrie_ir.m365
.coverage_output.status). The facts list each set (``principals``) with its retention class,
domain type and domain (the UPN's domain when it is a domain of the tenant, from the ``graph.domains`` and
``graph.organization`` snapshots, else its registrable domain).

**Files** (coverage.FileSpan): a parsed entry with records holds, for its scope, its requested window
(``--requested-start`` to ``--requested-end``, which adds ``stated_by_analyst``), else the ``filterStartDateTime`` to
``filterEndDateTime`` of its ``auditLogQuery`` object, else its observed span (first to last record); a ``capped``
entry holds only its observed span. Its qualifiers are the entry's that are coverage qualifiers, with
``cap_not_evaluable`` for a ``cap_state`` of ``not_evaluable``. A ``recognized`` entry holds nothing (it is not read);
the moments of its requested window, inside the incident window, that no file holds get the qualifier
``collector_unknown`` in every tenant and owner scope of its family (Q42): a collected file may hold them, but nothing reads it.
A recognized entry with a recorded filter, or without a requested window, adds no qualifier.

**Retention** (``expired`` and ``retention_not_established`` where no file holds a moment): from
knowledge/m365/retention.json, against the earliest ``--collected-utc`` of the family's entries (else of every
Microsoft 365 entry): what was gone at the earliest collection was gone at every later one. Where the reading
depends on what the case does not establish, the shortest and longest candidate retentions bound it: a moment is
``expired`` only when gone under the longest, ``retention_not_established`` when gone under the shortest. UAL: Audit
(Standard) (90 days before 2023-10-17, 180 on or after) to one year (E5-class users and non-user records [F3]);
sign-ins and directory audit: 7 days on Free, 30 on P1 and P2 (declared with ``m365 declare --entra-edition``; a Graph
list entry of the family shows a premium license [A3]); unknown, 7 to 30 days; message trace 90 days [A15]. Without
any collection time, every moment no file holds is ``retention_not_established``. So no moment is ``not_collected``
(a statement that it was retained at collection) without a retention that says so.

**Recording** (UAL; ``not_recording`` and ``recording_not_established`` apply whether or not a file holds the
moment, so they are cut by the records the case holds):

- a declared ``--auditing-on-since D``: ``not_recording``, cause ``not_enabled_before_incident``, qualifier
  ``stated_by_analyst``, before D; when the case holds a UAL record earlier than D, the declaration conflicts with the
  evidence (listed), and only the time before the earliest record is ``recording_not_established``;
- without a declaration: ``recording_not_established`` before the earliest UAL record of the case (auditing is not on
  by default for Business plans and unmanaged trials [A2], and a record shows it was on when it was written);
- ``UnifiedAuditLogIngestionEnabled`` False in a stated Exchange Online PowerShell session (auditing off at
  collection): ``recording_not_established`` after the latest UAL record of the case, qualifier
  ``stated_by_analyst`` (when it was turned off is not shown).

**Sign-in paths on Free.** With ``--entra-edition free`` declared, a sign-in or directory audit moment that no file
holds and that is retained is ``not_collected`` with the cause ``path_needs_premium_license`` [A3].

Pure Python over case.json and the store's rows; no network.
"""

from datetime import date, datetime, timedelta, timezone

from valkyrie_ir import coverage, registry
from valkyrie_ir.coverage import FileSpan, Finding, Retention, RetentionClass, RetentionSegment, Rule, Scope

UAL, SIGNIN, AUDIT, TRACE, SNAPSHOT = "m365-ual", "entra-signins", "entra-audit", "exo-message-trace", "m365-snapshot"
FAMILY_OF = {UAL: "ual", SIGNIN: "signin", AUDIT: "dir_audit", TRACE: "trace"}
OWNER_CELL_LIMIT = 250_000   # per-user cells written at most (Q70; measured in design section 13, M5 run 5)
SEARCH_PATHS = ("purview-portal", "search-unifiedauditlog", "mgmt-activity-api")   # [B9]
SIGNIN_KINDS = ("interactive", "non_interactive", "service_principal", "managed_identity")
CLASSES = {"ual": ("all",), "signin": SIGNIN_KINDS, "dir_audit": ("all",), "trace": ("messages",)}
ABSENT_PATH = {"ual": "any", "signin": "graph", "dir_audit": "graph", "trace": "any"}
MAILBOX_CLASS = "mailbox.non_e5_users"
SHARED_CLASS = "mailbox.shared_and_delegate"   # [B11]: what a user filter does not return
_US = timedelta(microseconds=1)


def _t(text):
    return coverage.utc(text) if isinstance(text, str) and text else None


def _knowledge():
    from valkyrie_ir.knowledge import dated
    return dated.m365("retention")


def _retention(entry_id: str) -> Retention:
    e = _knowledge().entry(entry_id)
    segs = tuple(RetentionSegment(date.fromisoformat(s["since"]) if s.get("since") else None, s.get("days"),
                                  s.get("years")) for s in e["segments"])
    return Retention(segs, tuple(e.get("claims") or ()))


def m365_entries(case) -> list:
    names = set(registry.m365_source_names())
    return [e for e in case.data.get("evidence") or [] if isinstance(e, dict) and e.get("source_type") in names]


def _filtered(e: dict) -> bool:
    """Whether the entry records a filter (module docstring): its cells are then not the tenant's."""
    if e.get("filter"):
        return True
    fs = e.get("filter_scope")
    if isinstance(fs, dict):
        if fs.get("stated") or fs.get("request_filter"):
            return True
        q = fs.get("query_object")
        if isinstance(q, dict) and (q.get("filters") or q.get("keyword_filter")):
            return True
    return False


def principal_of(e: dict) -> coverage.PrincipalSet:
    if _filtered(e):
        return coverage.PrincipalSet("user_filter", (f"filter.e{e['evidence_id']}",))
    return coverage.TENANT


def path_of(e: dict) -> str:
    fam = FAMILY_OF[e["source_type"]]
    if fam in ("signin", "dir_audit"):
        return f"graph-{e.get('api_version') or 'unknown'}"
    return e.get("collector") or ABSENT_PATH[fam]


def span_of(e: dict):
    """(start, end, stated) of what the entry holds, or None (module docstring)."""
    first, last = _t(e.get("observed_first_utc")), _t(e.get("observed_last_utc"))
    if e.get("cap_state") == "capped":
        return (first, last + _US, False) if first and last else None
    rs, re_ = _t(e.get("requested_start")), _t(e.get("requested_end"))
    if rs and re_ and rs < re_:
        return rs, re_, True
    q = (e.get("filter_scope") or {}).get("query_object") if isinstance(e.get("filter_scope"), dict) else None
    if isinstance(q, dict):
        qs, qe = _t(q.get("filter_start")), _t(q.get("filter_end"))
        if qs and qe and qs < qe:
            return qs, qe, False
    if first and last:
        return first, last + _US, False
    return None


def qualifiers_of(e: dict, stated_span: bool) -> frozenset:
    qs = {q for q in e.get("qualifiers") or () if q in coverage.QUALIFIERS}
    if e.get("cap_state") == "not_evaluable":
        qs.add("cap_not_evaluable")
    if stated_span:
        qs.add("stated_by_analyst")
    return frozenset(qs)


def classes_held(e: dict) -> tuple:
    fam = FAMILY_OF[e["source_type"]]
    if fam != "signin":
        return CLASSES[fam]
    held = ["interactive"]
    if e.get("default_interactive_only") == "no":   # a signInEventTypes filter: the kinds its records hold
        held += [k for k, n in (e.get("signin_kinds") or {}).items() if n and k in SIGNIN_KINDS and k != "interactive"]
    return tuple(dict.fromkeys(held))


# ----- intervals ----------------------------------------------------------------------------------------------------

def _merge(spans):
    out = []
    for a, b in sorted(s for s in spans if s[0] < s[1]):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def _minus(spans, cut):
    out = []
    for a, b in _merge(spans):
        pieces = [(a, b)]
        for c, d in _merge(cut):
            nxt = []
            for x, y in pieces:
                if d <= x or c >= y:
                    nxt.append((x, y))
                    continue
                if x < c:
                    nxt.append((x, c))
                if d < y:
                    nxt.append((d, y))
            pieces = nxt
        out += pieces
    return _merge(out)


def retention_findings(scope: Scope, candidates, collected, window) -> list:
    """expired and retention_not_established findings over ``window`` for ``scope`` (module docstring):
    ``candidates`` are the Retentions that may apply, shortest reading first; without a collection time, the whole
    window is retention_not_established."""
    if collected is None:
        return [Finding(scope, window.start, window.end, "retention_not_established")]
    expired, maybe = [], []
    tags = tuple(sorted({t for r in candidates for t in r.basis}))
    per = [coverage.expiry(scope, r, collected, window.start, window.end) for r in candidates]
    longest = per[-1]
    expired = [(f.start, f.end) for f in longest if f.code == "expired"]
    for fs in per:
        maybe += [(f.start, f.end) for f in fs]
    out = [Finding(scope, a, b, "expired", basis=tags) for a, b in _merge(expired)]
    out += [Finding(scope, a, b, "retention_not_established", basis=tags) for a, b in _minus(maybe, expired)]
    return out


# ----- the rules ----------------------------------------------------------------------------------------------------

def _earliest(entries, key):
    ts = [_t(e.get(key)) for e in entries]
    ts = [t for t in ts if t is not None]
    return min(ts) if ts else None


def _latest(entries, key):
    ts = [_t(e.get(key)) for e in entries]
    ts = [t for t in ts if t is not None]
    return max(ts) if ts else None


def edition(case, entries) -> tuple:
    """(edition class, basis): ``entra_free``, ``entra_p1``/``entra_p2`` or ``entra_premium`` (a Graph list entry), or
    None when not established."""
    from valkyrie_ir import declarations
    stated = declarations.current(case.data).get("entra_edition", {}).get("value")
    if stated in ("free", "p1", "p2"):
        return f"entra_{stated}", "entra_edition_declared"
    if any(e.get("role") == "parsed" and e.get("source_type") in (SIGNIN, AUDIT) for e in entries):
        return "entra_premium", "graph_list_in_case"
    return None, "not_established"


def assess(case, con, window) -> dict:
    """{"rules": [...], "facts": {...}} for ``window`` (module docstring)."""
    from valkyrie_ir import declarations
    from valkyrie_ir.m365 import licenses
    entries = m365_entries(case)
    parsed = [e for e in entries if e.get("role") == "parsed"]
    st = licenses.state(case, con) if con is not None and _has_snapshots(con) else {}
    dfo = licenses.defender(st)
    present = licenses.present_types(con)
    stated = declarations.current(case.data)
    facts = {"entries": [], "conflicts": [], "labels": [], "recognized": [], "inputs": {}}
    files, findings, scopes, retentions = [], [], [], []

    # files and their scopes
    paths: dict[str, set] = {f: set() for f in CLASSES}
    tenant_paths: dict[str, set] = {f: set() for f in CLASSES}
    by_scope: dict[tuple, Scope] = {}
    tenant_spans = []   # (path, entry, span) of the tenant-wide UAL files, for the classes beyond "all"
    recognized = [e for e in entries if e.get("role") == "recognized" and e.get("source_type") in FAMILY_OF]
    for e in parsed:
        fam = FAMILY_OF.get(e.get("source_type"))
        if fam is None:
            continue
        path, ps = path_of(e), principal_of(e)
        paths[fam].add(path)
        if ps.kind == "tenant":
            tenant_paths[fam].add(path)
        sp = span_of(e)
        facts["entries"].append({"evidence_id": e["evidence_id"], "family": fam, "path": path,
                                 "principal_set": ps.as_dict(), "span": None if sp is None else
                                 {"start_utc": coverage.iso(sp[0]), "end_utc": coverage.iso(sp[1]),
                                  "basis": ("requested_window" if sp[2] else "observed" if
                                            e.get("cap_state") == "capped" or not _query_span(e) else
                                            "query_object_filter")},
                                 "cap_state": e.get("cap_state"),
                                 "filter_kind": e.get("filter_kind") if ps.kind != "tenant" else None,
                                 # entry qualifiers that are not coverage qualifiers (none that this build's
                                 # intake records; an entry of another build may hold one): listed beside the
                                 # cells, never dropped
                                 "limits_outside_cells": sorted(set(e.get("qualifiers") or ())
                                                                - set(coverage.QUALIFIERS))})
        if fam == "signin" and e.get("api_version") == "v1.0":
            facts["labels"].append({"evidence_id": e["evidence_id"], "label": "interactive and successful federated "
                                    "sign-ins (per the v1.0 list page; graph.signin-list-v1-scope)"})
        held = classes_held(e)
        for cls in CLASSES[fam]:
            s = Scope(fam, path, cls, ps)
            by_scope[s.key()] = s
            if sp is not None and cls in held:
                files.append(FileSpan(s, sp[0], sp[1], e["evidence_id"], capped=e.get("cap_state") == "capped",
                                      qualifiers=qualifiers_of(e, sp[2])))
        if fam == "ual" and ps.kind == "tenant" and sp is not None:
            tenant_spans.append((path, e, sp))
        if fam == "ual" and ps.kind != "tenant" and e.get("filter_kind") == "user":   # Q39, [B11]
            s = Scope("ual", path, SHARED_CLASS, ps)
            by_scope[s.key()] = s
            findings.append(Finding(s, window.start, window.end, "not_observable", cause="user_filter_excludes",
                                    qualifiers=frozenset({"stated_by_analyst"}), basis=("B11",),
                                    evidence_ids=(e["evidence_id"],)))
    for fam in CLASSES:   # a family without a tenant-wide file: its tenant cells on the path "any" (or "graph")
        if not tenant_paths[fam]:
            for cls in CLASSES[fam]:
                s = Scope(fam, ABSENT_PATH[fam], cls)
                by_scope[s.key()] = s
            tenant_paths[fam].add(ABSENT_PATH[fam])

    # UAL classes beyond "all", on the tenant scope of each path
    users = _user_classes(st)
    mailbox = not users or any(c != "e5_class_user" for c in users.values())
    for path in sorted(tenant_paths["ual"]):
        sec = licenses.coverage_findings(window, dfo, present, path=path)
        findings += sec
        extra = [f.scope for f in sec]
        if mailbox and path in SEARCH_PATHS:
            ms = Scope("ual", path, MAILBOX_CLASS)
            findings.append(Finding(ms, window.start, window.end, "not_observable", cause="search_path_excludes",
                                    basis=("B9",)))
            extra.append(ms)
        for s in extra:
            by_scope[s.key()] = s
            for p, e, sp in tenant_spans:
                if p == path:
                    files.append(FileSpan(s, sp[0], sp[1], e["evidence_id"], capped=e.get("cap_state") == "capped",
                                          qualifiers=qualifiers_of(e, sp[2])))

    # per-user cells (Q43, Q56): one owner principal set per user of the license snapshot, named by its pseudonym,
    # on every tenant path of the UAL, holding what the path's tenant-wide files hold, with the user's own retention
    owner_ret: dict[tuple, list] = {}
    facts["principals"], facts["principals_not_built"], facts["principals_limit"] = [], None, None
    if users:
        key = _pseudonym_key(case)
        n_paths = len(tenant_paths["ual"])
        n_days = sum(1 for _d in coverage._days(window.start, window.end))
        n_cells = len(users) * n_paths * n_days
        if n_cells > OWNER_CELL_LIMIT:
            facts["principals_limit"] = {"users": len(users), "paths": n_paths, "days": n_days, "cells": n_cells,
                                         "limit": OWNER_CELL_LIMIT}
            facts["principals_not_built"] = (
                f"the per-user cells would number {n_cells:,} ({len(users):,} user(s) x {n_paths:,} UAL path(s) x "
                f"{n_days:,} day(s)), more than the {OWNER_CELL_LIMIT:,} this build writes (Q70); no user is assessed "
                f"per user, and the tenant cells still hold every user's records")
        elif key is None:
            facts["principals_not_built"] = ("the case has no pseudonym key yet (m365 coverage and m365 report make "
                                             "it); the per-user principal sets are named by pseudonyms under it")
        else:
            one = {"audit_standard": [_retention("ual.audit-standard")],
                   "e5_class_user": [_retention("ual.e5-class-user")]}
            tenant_domains = _tenant_domains(st)
            for k, tok, upn in owner_tokens(key, st, users):
                facts["principals"].append({"token": tok, "kind": "owner", "retention_class": users[k],
                                            **_domain_of(upn, tenant_domains)})
                for path in sorted(tenant_paths["ual"]):
                    s = Scope("ual", path, "all", coverage.PrincipalSet("owner", (tok,)))
                    by_scope[s.key()] = s
                    owner_ret[s.key()] = one.get(users[k]) or [_retention("ual.audit-standard"),
                                                               _retention("ual.e5-class-user")]
                    for p, e, sp in tenant_spans:
                        if p == path:
                            files.append(FileSpan(s, sp[0], sp[1], e["evidence_id"],
                                                  capped=e.get("cap_state") == "capped",
                                                  qualifiers=qualifiers_of(e, sp[2])))

    # recognized files (Q42): collector_unknown on the unheld moments of the requested window
    for e in recognized:
        got = recognized_findings(e, by_scope.values(), files, window)
        findings += got
        facts["recognized"].append(recognized_fact(e, got))

    # retention
    all_collected = _earliest(entries, "collected_utc")
    ed, ed_basis = edition(case, entries)
    entra_ret = {"entra_free": [_retention("signin.entra-free")], "entra_p1": [_retention("signin.entra-p1")],
                 "entra_p2": [_retention("signin.entra-p2")], "entra_premium": [_retention("signin.entra-p1")],
                 None: [_retention("signin.entra-free"), _retention("signin.entra-p1")]}
    audit_ret = {"entra_free": [_retention("dir-audit.entra-free")], "entra_p1": [_retention("dir-audit.entra-p1")],
                 "entra_p2": [_retention("dir-audit.entra-p2")], "entra_premium": [_retention("dir-audit.entra-p1")],
                 None: [_retention("dir-audit.entra-free"), _retention("dir-audit.entra-p1")]}
    candidates = {"ual": [_retention("ual.audit-standard"), _retention("ual.e5-class-user")],
                  "signin": entra_ret[ed], "dir_audit": audit_ret[ed], "trace": [_retention("trace.message-data")]}
    collected = {}
    for fam in CLASSES:
        own = [e for e in entries if FAMILY_OF.get(e.get("source_type")) == fam]
        collected[fam] = _earliest(own, "collected_utc") or all_collected
    for s in by_scope.values():
        findings += retention_findings(s, owner_ret.get(s.key()) or candidates[s.family], collected[s.family],
                                       window)
        if s.family in ("signin", "dir_audit") and ed == "entra_free":
            findings.append(Finding(s, window.start, window.end, "not_collected", cause="path_needs_premium_license",
                                    basis=("A3",), declarations=("entra_edition",)))

    # recording (UAL)
    ual_parsed = [e for e in parsed if e.get("source_type") == UAL and e.get("records_parsed")]
    first = _earliest(ual_parsed, "observed_first_utc")
    last = _latest(ual_parsed, "observed_last_utc")
    on_since = _t((stated.get("auditing_on_since") or {}).get("value"))
    rec = []
    if on_since is not None and (first is None or on_since <= first):
        rec.append((window.start, min(on_since, window.end), "not_recording", "not_enabled_before_incident",
                    frozenset({"stated_by_analyst"}), ("auditing_on_since",), ("A2",), ()))
    else:
        if on_since is not None:
            facts["conflicts"].append({"declaration": "auditing_on_since", "stated": coverage.iso(on_since),
                                       "evidence": f"the case holds a UAL record at {coverage.iso(first)}, earlier "
                                                   f"than the declared time auditing was turned on"})
        until = first if first is not None else window.end
        rec.append((window.start, min(until, window.end), "recording_not_established", None, frozenset(), (),
                    ("A2",), ()))
    aud = licenses.auditing_at_collection(st)
    facts["inputs"]["auditing_at_collection"] = {k: aud[k] for k in ("state", "reason")}
    if aud["state"] == licenses.OFF_AT_COLLECTION:
        rec.append((max(window.start, last + _US) if last else window.start, window.end, "recording_not_established",
                    None, frozenset({"stated_by_analyst"}), (), ("A2",), tuple(aud["evidence_ids"])))
    for s in by_scope.values():
        if s.family != "ual":
            continue
        for a, b, code, cause, quals, decl, tags, ids in rec:
            if a < b:
                findings.append(Finding(s, a, b, code, cause=cause, qualifiers=quals, declarations=decl, basis=tags,
                                        evidence_ids=ids))

    # deadlines
    retentions.append(RetentionClass("ual", "audit_standard", _retention("ual.audit-standard")))
    if not users or any(c != "audit_standard" for c in users.values()):
        retentions.append(RetentionClass("ual", "e5_class_user", _retention("ual.e5-class-user")))
    for fam, table in (("signin", entra_ret), ("dir_audit", audit_ret)):
        if ed is None:
            retentions += [RetentionClass(fam, "entra_free", table[None][0]), RetentionClass(fam, "entra_p1_p2",
                                                                                            table[None][1])]
        else:
            retentions.append(RetentionClass(fam, ed.replace("_premium", "_p1_p2"), table[ed][0]))
    retentions.append(RetentionClass("trace", "any", _retention("trace.message-data")))
    retentions.append(RetentionClass("trace", "client_ip", _retention("trace.client-ip")))

    mbx = licenses.mailbox_auditing_at_collection(st)
    facts["inputs"].update({
        "entra_edition": {"class": ed, "basis": ed_basis},
        # the reason without the snapshot label, which is the analyst's free text
        "defender_for_office_365": {"plan1": dfo["plan1"], "plan2": dfo["plan2"], "reason": _dfo_reason(st, dfo)},
        "mailbox_auditing_at_collection": {k: mbx[k] for k in ("state", "reason", "audit_enabled_reading")},
        "user_retention": _counts(users),
        "federated_domains": len(licenses.federated_domains(st)["domains"]),
        "snapshots": {k: {"completeness": v["completeness"], "evidence_ids": v["evidence_ids"]}
                      for k, v in sorted(st.items())},
        "collected_utc": {f: coverage.iso(t) if t else None for f, t in collected.items()},
        "earliest_ual_record_utc": coverage.iso(first) if first else None,
        "latest_ual_record_utc": coverage.iso(last) if last else None})
    rule = Rule("m365", files=tuple(files), findings=tuple(findings), scopes=tuple(by_scope.values()),
                retentions=tuple(retentions))
    return {"rules": [rule], "facts": facts}


def recognized_findings(e: dict, scopes, files, window) -> list:
    """The findings of a recognized entry (module docstring): ``collector_unknown`` over the moments of its requested
    window, within ``window``, that no file holds, in every tenant scope of its family. A filtered one, or one without
    a requested window, adds none."""
    rs, re_ = _t(e.get("requested_start")), _t(e.get("requested_end"))
    if not (rs and re_ and rs < re_) or _filtered(e):
        return []
    rs, re_ = max(rs, window.start), min(re_, window.end)
    fam = FAMILY_OF[e["source_type"]]
    out = []
    for s in sorted(scopes, key=Scope.key):
        if s.family != fam or s.principal_set.kind not in ("tenant", "owner"):
            continue
        held = [(f.start, f.end) for f in files if f.scope.key() == s.key()]
        out += [Finding(s, a, b, None, qualifiers=frozenset({"collector_unknown"}), evidence_ids=(e["evidence_id"],))
                for a, b in _minus([(rs, re_)], held)]
    return out


def recognized_fact(e: dict, findings) -> dict:
    """What the coverage facts list for a recognized entry: its collector, and the requested window whose unheld
    moments carry collector_unknown (None when it adds none, with the reason)."""
    rs, re_ = _t(e.get("requested_start")), _t(e.get("requested_end"))
    if findings:
        why = None
    elif not (rs and re_ and rs < re_):
        why = "no requested window (--requested-start and --requested-end)"
    elif _filtered(e):
        why = "a recorded filter: the file's cells would not be the tenant's"
    else:
        why = "every moment of its requested window inside the incident window is held by a read file"
    return {"evidence_id": e["evidence_id"], "collector": e.get("collector"),
            "collector_unknown": None if findings else why,
            "requested_window": None if not (rs and re_ and rs < re_) else
            {"start_utc": coverage.iso(rs), "end_utc": coverage.iso(re_)}}


def _dfo_reason(st: dict, dfo: dict) -> str:
    from valkyrie_ir.m365 import snapshot
    k = st.get(snapshot.SKUS)
    if k is None:
        return "the case holds no license snapshot (graph.subscribed_skus)"
    return (f"graph.subscribed_skus is {k['completeness']} in the latest snapshot that holds it (evidence "
            f"{', '.join(map(str, k['evidence_ids']))})"
            + ("; a capabilityStatus or provisioningStatus value the pages do not list"
               if "the pages do not list" in dfo["reason"] else ""))


def _query_span(e: dict) -> bool:
    q = (e.get("filter_scope") or {}).get("query_object") if isinstance(e.get("filter_scope"), dict) else None
    return isinstance(q, dict) and bool(q.get("filter_start") and q.get("filter_end"))


def _has_snapshots(con) -> bool:
    from valkyrie_ir import store
    from valkyrie_ir.m365 import snapshot
    return snapshot.OBJECT_TABLE in store.existing_tables(con)


def _user_classes(st: dict) -> dict:
    """{user object key: retention class} of every user of the graph.user_licenses snapshot (empty without one)."""
    from valkyrie_ir.m365 import licenses, snapshot
    users = st.get(snapshot.USERS)
    if users is None:
        return {}
    return {k: licenses.user_retention(st, object_id=k)["class"] for k in users["objects"]}


def _pseudonym_key(case):
    """The case's pseudonym key, or None: the rules never make one (the commands that write pseudonyms do, under the
    case lock, before they compute the cells)."""
    from valkyrie_ir import pseudonyms
    return pseudonyms.load(case)


def owner_tokens(key: bytes, st: dict, users: dict) -> list:
    """[(user object key, pseudonym, user principal name or "object:<key>")] of the users of the graph.user_licenses
    snapshot, by pseudonym. Two users whose pseudonyms share their 12 hex characters refuse the cells
    (pseudonyms.PseudonymError): one scope would hold both."""
    from valkyrie_ir import pseudonyms
    from valkyrie_ir.m365 import snapshot
    objs = st[snapshot.USERS]["objects"]
    out, seen = [], {}
    for k in users:
        upn = objs[k].get("userPrincipalName")
        ident = upn if isinstance(upn, str) and upn.strip() else f"object:{k}"
        tok = pseudonyms.token(key, "user", ident)
        n = pseudonyms.normalized(ident)
        if seen.setdefault(tok, n) != n:
            raise pseudonyms.PseudonymError(f"two users of the graph.user_licenses snapshot would have the pseudonym "
                                            f"{tok} (a collision of its 12 hex characters); no per-user cell is "
                                            f"built and nothing was written")
        out.append((k, tok, ident))
    return sorted(out, key=lambda x: x[1])


def _tenant_domains(st: dict) -> set:
    """The tenant's domains: the graph.domains objects and the organization's verifiedDomains, in IDNA ASCII."""
    from valkyrie_ir.m365 import snapshot
    from valkyrie_ir.sendgrid import privacy
    out = set()
    for k, a in ((st.get(snapshot.DOMAINS) or {}).get("objects") or {}).items():
        out.add(privacy.idna_ascii(str(a.get("id") or k).strip().lower()))
    for a in ((st.get(snapshot.ORG) or {}).get("objects") or {}).values():
        for d in a.get("verifiedDomains") or []:
            if isinstance(d, dict) and isinstance(d.get("name"), str) and d["name"].strip():
                out.add(privacy.idna_ascii(d["name"].strip().lower()))
    return out


def _domain_of(upn: str, tenant_domains: set) -> dict:
    """{"domain_type", "domain"} of a user (design section 8): ``tenant`` with the domain when the UPN's domain is one
    of the tenant's, else ``external`` with its registrable domain; ``unknown`` without a UPN."""
    from valkyrie_ir.knowledge import data
    from valkyrie_ir.sendgrid import privacy
    if upn.startswith("object:") or upn.count("@") != 1:
        return {"domain_type": "unknown", "domain": None}
    dom = privacy.idna_ascii(upn.rsplit("@", 1)[1].strip().lower())
    if dom in tenant_domains:
        return {"domain_type": "tenant", "domain": dom}
    return {"domain_type": "external", "domain": data.registrable_domain(dom)[0]}


def _counts(users: dict) -> dict:
    out: dict[str, int] = {}
    for c in users.values():
        out[c] = out.get(c, 0) + 1
    return dict(sorted(out.items()))


def rules(case, con, window=None) -> list:
    """The pack's coverage rules over ``window``, by default the case's incident window (coverage.case_window)."""
    return assess(case, con, window or coverage.case_window(case.data))["rules"]
