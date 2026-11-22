"""What ``m365 report`` writes (design sections 3, 7 and 9): a coverage-centered report of the case's Microsoft 365
evidence, as ``reports/m365-<time>.md`` and ``reports/m365-<time>.json``, from the coverage cells of the incident
window (valkyrie_ir.m365.coverage_output), the entries of case.json, the snapshots and declarations the coverage rules
read, and playbook P0 (valkyrie_ir.m365.catalog).

**Sections**, in this order: the detection banner; the case and tenant facts with their basis (the tenant ID, the
statements in force of ``m365 declare`` other than ``--note``, each "stated by analyst, not reproduced", and every
conflict with the evidence); the evidence by shape and status; coverage (per scope, runs of days with one code,
cause and qualifiers, and the counts of each code); the deadlines; field availability (per entry, the fields whose
records are not all ``populated``); caps and truncation; what the evidence cannot show; the P0 checklist with each
step's state; the method; the vendor-documentation block (valkyrie_ir.references.render_markdown over every P0
reference); the audit head before the report and the ``verify --expect-head`` line. The JSON document holds the same
content as data.

**P0 states** (``p0_states``): ``answered``, ``answered_with_limits`` or ``open``, each with the reason, from the
facts the coverage rules return and the cells (``STATE_RULES``). P0-9 is listed as ``not_declared`` with the reason of
``catalog.NOT_DECLARED``; P0-5 carries its note. A statement of ``m365 declare`` in force settles the part of a step
it states (design section 3: P0-2 and P0-3 read "answered with limits" or "open" unless snapshots or declarations
settle them), and the reason then says "stated by analyst, not reproduced". P0-11 reads "with limits" when sign-ins or
directory audit have deadlines for more than one license class (the edition is not established); the UAL's two
classes are per-user classes and are no limit.

**Privacy.** No user principal name, address, display name or device name is written: the report names evidence
entries by their id, never their path; it holds no ``--filter`` or ``--note`` text, request line, snapshot label or
value of a record; principal sets are the tokens of the cells (``tenant``, ``filter.e<id>``, and a user's pseudonym,
listed with its retention class, domain type and domain: the UPN's domain when it is a domain of the tenant, else its
registrable domain); the inputs are counts.
Every text that comes from a case entry (shapes, collectors, cap bases, field names) is escaped as the SendGrid report
escapes external strings (``sendgrid.report.code``). The full report passes through the identity gate in
mask mode (valkyrie_ir.m365.identity_gate: a display or device name of the case becomes its pseudonym, and a user
principal name or any address refuses the report); a document that still holds an address (``ADDRESS``) is refused
too, before anything is written.

**The shareable report** (``--shareable``: ``shareable``, ``write`` with ``shareable=True``) is
``reports/m365-shareable-<time>.md`` and ``.json`` and three CSV tables (``-coverage.csv``: the runs of days per
scope; ``-p0.csv``: the P0 states; ``-evidence.csv``: the entries), written beside the full report. It holds no
identity data at all (design section 8): the tenant ID and the declared ``--tenant-id`` are left out, a declaration
conflict keeps only the name of the declaration, the per-user principal sets are counted (sets by domain type and by
retention class, user-days by code; Q60) in place of their scopes, and no pseudonym is written. Every file passes the identity gate in
refuse mode, with the case's tenant IDs forbidden too; a hit refuses the whole run, before anything is written.

**Attention** (``attention``): the report needs the analyst's attention unless the coverage status is ``covered``,
every declared P0 step is ``answered`` and no declaration conflicts with the evidence; ``m365 report`` then exits 1.
"""

import json
import os
import re

from valkyrie_ir import __version__, coverage
from valkyrie_ir.m365 import catalog, coverage_output

ANSWERED, LIMITS, OPEN, NOT_DECLARED = "answered", "answered_with_limits", "open", "not_declared"
STATES = (ANSWERED, LIMITS, OPEN, NOT_DECLARED)
STATE_TEXT = {ANSWERED: "answered", LIMITS: "answered with limits", OPEN: "open", NOT_DECLARED: "not declared"}
# An address as the report refuses it: a local part, "@" and a domain of at least two labels. (The reference grammar's
# "@2026-11-10" and Graph's "@odata.nextLink" are not addresses.)
ADDRESS = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
REPORT_PREFIX = "m365"
REPORT_SCHEMA = 1
# The statements of m365 declare the report shows: every one but --note, whose text may name a person.
SHOWN_DECLARATIONS = ("tenant_id", "cloud", "entra_edition", "audit", "auditing_on_since", "incident_start",
                      "remediated_utc")
ANSWERED_BY = {
    "P0-1": "m365 declare; the graph.subscribed_skus, graph.user_licenses and graph.organization snapshots",
    "P0-2": "the exo.admin_audit_log_config snapshot, the UAL records, m365 declare --auditing-on-since",
    "P0-3": "the graph.user_licenses and graph.subscribed_skus snapshots, the exo.mailbox_audit snapshot",
    "P0-4": "the intake entries (collector, --filter, --requested-start and --requested-end)",
    "P0-5": "cap_state per entry",
    "P0-6": "the expired and retention_not_established cells of sign-ins and directory audit",
    "P0-7": "the graph.domains snapshot",
    "P0-8": "the exo-message-trace entries and their cells",
    "P0-10": "the not_observable, not_recording and not-established cells",
    "P0-11": "the coverage deadlines",
}
FAMILY_SOURCE = {"ual": "m365-ual", "signin": "entra-signins", "dir_audit": "entra-audit",
                 "trace": "exo-message-trace"}


def _code(s, limit: int = 160) -> str:
    from valkyrie_ir.sendgrid.report import code
    return code(s, limit)


def _clean(s, limit: int = 300) -> str:
    from valkyrie_ir.sendgrid.report import clean
    return clean(s, limit)


# ----- the P0 checklist -------------------------------------------------------------------------------------------

def _state(parts: list) -> str:
    """ANSWERED when every part is established, OPEN when none is, else LIMITS."""
    if all(parts):
        return ANSWERED
    return OPEN if not any(parts) else LIMITS


def _snap(inputs: dict, kind: str) -> str | None:
    s = inputs["snapshots"].get(kind)
    return None if s is None else s["completeness"]


def _p0_1(ctx) -> tuple:
    inp, stated = ctx["inputs"], ctx["stated"]
    parts = {"tenant ID": ctx["tenant"][0] is not None, "cloud": "cloud" in stated,
             "Entra edition": inp["entra_edition"]["class"] is not None,
             "Audit (Standard) or (Premium)": "audit" in stated,
             "licenses per user": bool(inp["user_retention"]) and "not_established" not in inp["user_retention"]
             and _snap(inp, "graph.user_licenses") == "complete"}
    missing = [k for k, v in parts.items() if not v]
    return _state(list(parts.values())), ("established: " + ", ".join(k for k, v in parts.items() if v)
                                         if not missing else "not established: " + ", ".join(missing))


def _p0_2(ctx) -> tuple:
    inp, stated, w = ctx["inputs"], ctx["stated"], ctx["window"]
    first = inp["earliest_ual_record_utc"]
    conflict = any(c["declaration"] == "auditing_on_since" for c in ctx["conflicts"])
    aud = inp["auditing_at_collection"]["state"]
    if first is not None and coverage.utc(first) <= w.start:
        return ANSWERED, (f"the case holds a UAL record at {first}, at or before the window's start: auditing was on "
                          f"then")
    if "auditing_on_since" in stated and not conflict:
        on = stated["auditing_on_since"]["value"]
        return ANSWERED, (f"auditing on since {on}, stated by analyst, not reproduced (m365 declare "
                          f"--auditing-on-since); no record or snapshot in the case shows the auditing status before "
                          f"the earliest UAL record")
    why = []
    if conflict:
        why.append("the declared --auditing-on-since conflicts with the evidence")
    if first is not None:
        why.append(f"the earliest UAL record is at {first}, after the window's start")
    if aud != "not_established":
        why.append(f"auditing at collection: {aud} (it says nothing about the time before the incident)")
    if why:
        return LIMITS, "; ".join(why) + "; the auditing-status change records are not read"
    return OPEN, "no UAL record, no auditing snapshot and no declaration in the case"


def _p0_3(ctx) -> tuple:
    inp = ctx["inputs"]
    users = inp["user_retention"]
    have_users = bool(users) and _snap(inp, "graph.user_licenses") == "complete"
    known = have_users and "not_established" not in users
    mbx = _snap(inp, "exo.mailbox_audit") == "complete"
    state = _state([known, mbx]) if have_users or mbx else OPEN
    counts = ", ".join(f"{n:,} {k}" for k, n in users.items()) or "no user license snapshot"
    return state, (f"per-user UAL retention: {counts}; Get-Mailbox snapshot: "
                   f"{_snap(inp, 'exo.mailbox_audit') or 'none'}")


def _p0_4(ctx) -> tuple:
    es = [e for e in ctx["entries"] if e.get("role") == "parsed" and e.get("source_type") in FAMILY_SOURCE.values()]
    if not es:
        return OPEN, "no parsed UAL, sign-in, directory audit or message trace entry"
    no_window = [e["evidence_id"] for e in es if not (e.get("requested_start") and e.get("requested_end"))]
    no_filter = [e["evidence_id"] for e in es if "filter_unrecorded" in (e.get("qualifiers") or ())]
    no_collector = [e["evidence_id"] for e in es if not e.get("collector")]
    filtered = [e["evidence_id"] for e in es if coverage_output.coverage_rules._filtered(e)]
    why = []
    if no_window:
        why.append("no requested window: evidence " + ", ".join(map(str, no_window)))
    if no_filter:
        why.append("filter not recorded: evidence " + ", ".join(map(str, no_filter)))
    if no_collector:
        why.append("collector unknown: evidence " + ", ".join(map(str, no_collector)))
    if filtered:
        why.append("filtered (their cells are their own principal set; a user filter misses shared mailboxes and "
                   "delegates): evidence " + ", ".join(map(str, filtered)))
    if ctx["recognized"]:
        why.append("recognized and not read: evidence " + ", ".join(str(r["evidence_id"]) for r in ctx["recognized"]))
    return (LIMITS if why else ANSWERED), ("; ".join(why) if why else
                                           f"{len(es):,} entries, each with its collector, window and filter")


def _p0_5(ctx) -> tuple:
    es = [e for e in ctx["entries"] if e.get("role") in ("parsed", "recognized")
          and e.get("source_type") in FAMILY_SOURCE.values()]
    if not es:
        return OPEN, "no UAL, sign-in, directory audit or message trace entry"
    by: dict = {}
    for e in es:
        by.setdefault(e.get("cap_state") or "unknown", []).append(e["evidence_id"])
    text = "; ".join(f"{k}: evidence {', '.join(map(str, v))}" for k, v in sorted(by.items()))
    return (ANSWERED if set(by) == {"not_capped"} else LIMITS), text


def _p0_6(ctx) -> tuple:
    cells = [c for c in ctx["cells"] if c["family"] in ("signin", "dir_audit")]
    if ctx["inputs"]["collected_utc"].get("signin") is None:
        return OPEN, "no collection time (--collected-utc): retention at collection cannot be read"
    expired = sum(c["code"] == "expired" for c in cells)
    rne = sum(c["code"] == "retention_not_established" for c in cells)
    text = (f"{expired:,} sign-in and directory audit cell(s) expired, {rne:,} retention_not_established "
            f"(Entra edition: {ctx['inputs']['entra_edition']['class'] or 'not established'})")
    return (LIMITS if rne else ANSWERED), text


def _p0_7(ctx) -> tuple:
    s = _snap(ctx["inputs"], "graph.domains")
    n = ctx["inputs"]["federated_domains"]
    if s is None:
        return OPEN, "no graph.domains snapshot"
    return (ANSWERED if s == "complete" else LIMITS), f"graph.domains {s}: {n:,} federated domain(s)"


def _p0_8(ctx) -> tuple:
    es = [e for e in ctx["entries"] if e.get("role") == "parsed" and e.get("source_type") == "exo-message-trace"]
    cells = [c for c in ctx["cells"] if c["family"] == "trace"]
    if not es:
        return OPEN, "no message trace entry"
    limited = sum(c["code"] != "covered" or bool(c["qualifiers"]) for c in cells)
    return (LIMITS if limited else ANSWERED), (f"{len(es):,} message trace entr{'y' if len(es) == 1 else 'ies'}; "
                                               f"{limited:,} of {len(cells):,} trace cells not covered or with limits")


def _p0_10(ctx) -> tuple:
    n = sum(c["code"] in coverage_output.CANNOT_SHOW for c in ctx["cells"])
    return ANSWERED, f"{n:,} cell(s) the evidence cannot show, listed under 'What the evidence cannot show'"


def _p0_11(ctx) -> tuple:
    ds = ctx["deadlines"]
    if not ds:
        return OPEN, "no deadline"
    two = sorted({d["family"] for d in ds if sum(x["family"] == d["family"] for x in ds) > 1})
    text = f"{len(ds):,} deadline(s)" + (f"; more than one license class for {', '.join(two)}" if two else "")
    return (LIMITS if any(f in ("signin", "dir_audit") for f in two) else ANSWERED), text


STATE_RULES = {"P0-1": _p0_1, "P0-2": _p0_2, "P0-3": _p0_3, "P0-4": _p0_4, "P0-5": _p0_5, "P0-6": _p0_6,
               "P0-7": _p0_7, "P0-8": _p0_8, "P0-10": _p0_10, "P0-11": _p0_11}


def p0_states(ctx) -> list[dict]:
    """The P0 checklist in the design's step order: each step with its state and the reason (module docstring)."""
    steps = {s.id: s for s in catalog.STEPS}
    out = []
    for sid in catalog.ORDER:
        if sid in catalog.NOT_DECLARED:
            out.append({"id": sid, "state": NOT_DECLARED, "text": None, "reason": catalog.NOT_DECLARED[sid],
                        "answered_by": None, "references": [], "note": None})
            continue
        state, reason = STATE_RULES[sid](ctx)
        s = steps[sid]
        out.append({"id": sid, "state": state, "text": s.text, "reason": reason, "answered_by": ANSWERED_BY[sid],
                    "references": [r.ref for r in s.references], "note": catalog.NOTES.get(sid)})
    return out


# ----- the document -----------------------------------------------------------------------------------------------

def _entry_row(e: dict) -> dict:
    keep = ("evidence_id", "source_type", "role", "shape", "shape_status", "collector", "api_version",
            "snapshot_kind", "completeness", "records_parsed", "records_rejected", "cap_state", "observed_first_utc",
            "observed_last_utc", "requested_start", "requested_end", "collected_utc")
    row = {k: e.get(k) for k in keep}
    row["filtered"] = coverage_output.coverage_rules._filtered(e)
    row["qualifiers"] = sorted(e.get("qualifiers") or ())
    return row


def _fields(e: dict) -> list[dict]:
    out = []
    fs = e.get("field_states")
    if not isinstance(fs, dict):
        return out
    for name, counts in sorted(fs.items()):
        if isinstance(counts, dict) and any(k != "populated" and n for k, n in counts.items()):
            out.append({"field": name, "states": {k: n for k, n in sorted(counts.items())}})
    return out


def _runs(cells) -> list[dict]:
    out = []
    for first, last, n, cell in coverage_output._runs(cells):
        out.append({"from_day": first, "to_day": last, "days": n, "code": cell["code"], "cause": cell["cause"],
                    "qualifiers": cell["qualifiers"], "basis": cell["basis"]})
    return out


def build(case, con, now) -> dict:
    """The report document of the case (module docstring); raises coverage.WindowNotEvaluable without an incident
    window."""
    from valkyrie_ir import declarations
    from valkyrie_ir.m365 import tenant
    cov, facts = coverage_output.compute(case, con, now)
    entries = coverage_output.coverage_rules.m365_entries(case)
    stated = declarations.current(case.data)
    conflicts = [{"declaration": c["declaration"], "stated": c["stated"], "evidence": c["evidence"]}
                 for c in facts["conflicts"]]
    conflicts += [{"declaration": c.key, "stated": c.stated, "evidence": c.fact.source}
                  for c in declarations.conflicts(stated, declarations.facts(case))]
    t = tenant.case_tenant(case.data)
    scopes: dict[str, list] = {}
    for c in cov.cells:
        scopes.setdefault(coverage_output.scope_label(c), []).append(c)
    ctx = {"inputs": facts["inputs"], "stated": stated, "conflicts": conflicts, "window": cov.window,
           "entries": entries, "cells": cov.cells, "deadlines": cov.deadlines, "recognized": facts["recognized"],
           "tenant": t}
    counts: dict[str, int] = {}
    for c in cov.cells:
        counts[c["code"]] = counts.get(c["code"], 0) + 1
    cannot = []
    for label, cells in scopes.items():
        bad = sorted({c["code"] for c in cells if c["code"] in coverage_output.CANNOT_SHOW}, key=coverage.CODES.index)
        if bad:
            cannot.append({"scope": label, "codes": bad, "days": sum(c["code"] in coverage_output.CANNOT_SHOW
                                                                      for c in cells), "of_days": len(cells)})
    return {
        "kind": "m365-report", "schema_version": REPORT_SCHEMA, "tool_version": __version__,
        "banner": coverage.NO_DETECTIONS,
        "computed_against_utc": coverage.iso(now),
        "case": {"tenant_id": t[0], "tenant_basis": t[1],
                 "declarations": {k: {"value": stated[k]["value"], "basis": declarations.BASIS}
                                  for k in SHOWN_DECLARATIONS if k in stated},
                 "conflicts": conflicts},
        "window": cov.window.as_dict(),
        "coverage": {"status": coverage_output.status(cov, facts), "cells": len(cov.cells),
                     "codes": {k: counts[k] for k in coverage.CODES if k in counts},
                     "scopes": [{"scope": label, "family": cells[0]["family"], "path": cells[0]["path"],
                                 "record_class": cells[0]["record_class"],
                                 "principal_set": cells[0]["principal_set"], "runs": _runs(cells)}
                                for label, cells in scopes.items()]},
        "deadlines": cov.deadlines,
        "evidence": [_entry_row(e) for e in entries],
        "field_availability": [{"evidence_id": e["evidence_id"], "fields": _fields(e)} for e in entries
                               if _fields(e)],
        "caps": [{"evidence_id": e["evidence_id"], "cap_state": e.get("cap_state"),
                  "cap_basis": [_clean(b) for b in (e.get("cap_basis") or [])][:20]} for e in entries
                 if e.get("cap_state") is not None],
        "cannot_show": cannot,
        "labels": facts["labels"],
        "recognized": facts["recognized"],
        "inputs": facts["inputs"],
        "principals": facts.get("principals") or [],
        "principals_not_built": facts.get("principals_not_built"),
        "p0": p0_states(ctx),
    }


def attention(doc: dict) -> bool:
    return (doc["coverage"]["status"] != "covered" or bool(doc["case"]["conflicts"])
            or any(s["state"] not in (ANSWERED, NOT_DECLARED) for s in doc["p0"]))


# ----- Markdown -----------------------------------------------------------------------------------------------------

def _cell(v) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, int):
        return f"{v:,}"
    return _code(v)


def markdown(doc: dict, stamp: str, head: tuple) -> str:
    from valkyrie_ir import references
    w = doc["window"]
    title = "Microsoft 365 coverage report, shareable" if doc.get("shareable") else "Microsoft 365 coverage report"
    L = [f"# {title} ({stamp})", "", f"> {doc['banner']}", "",
         f"valkyrie-ir {doc['tool_version']}. Deadlines are computed against {doc['computed_against_utc']}, the time "
         f"the report ran.", "", "## Case and tenant", ""]
    c = doc["case"]
    if "tenant_id" in c:
        basis = _clean(c["tenant_basis"]) if c["tenant_basis"] else "no tenant ID in the case"
        L.append(f"- Tenant ID: {_cell(c['tenant_id'])} ({basis})")
    else:
        L.append("- Tenant ID: left out of the shareable report (the full report shows it with its basis)")
    for k, v in c["declarations"].items():
        L.append(f"- {k}: {_cell(v['value'])} ({v['basis']})")
    if not c["declarations"]:
        L.append("- No statement of `m365 declare` is in force.")
    for x in c["conflicts"]:
        if "stated" in x:
            L.append(f"- Declaration conflict: {x['declaration']} {_cell(x['stated'])}: {_clean(x['evidence'])}")
        else:
            L.append(f"- Declaration conflict: {x['declaration']} (the stated value and the evidence are in the full "
                     f"report)")
    L += ["", f"Incident window: {w['start_utc']} ({w['start_basis']}) to {w['end_utc']} ({w['end_basis']}).", "",
          "## Evidence by shape and status", "",
          "| Evidence | Source type | Role | Shape | Shape status | Collector | Records | Rejected | Cap state | "
          "Observed first | Observed last | Filtered |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for e in doc["evidence"]:
        shape = e["shape"] if not e.get("snapshot_kind") else f"{e['shape']} ({e['snapshot_kind']})"
        L.append(f"| {e['evidence_id']} | {_cell(e['source_type'])} | {_cell(e['role'])} | {_cell(shape)} | "
                 f"{_cell(e['shape_status'])} | {_cell(e['collector'])} | {_cell(e['records_parsed'])} | "
                 f"{_cell(e['records_rejected'])} | {_cell(e['cap_state'])} | {_cell(e['observed_first_utc'])} | "
                 f"{_cell(e['observed_last_utc'])} | {_cell(e['filtered'])} |")
    cv = doc["coverage"]
    L += ["", "## Coverage", "", f"Status: {cv['status']} ({cv['cells']:,} cells: "
          + ", ".join(f"{n:,} {k}" for k, n in cv["codes"].items()) + ")."
          + (f" These counts include the {doc['per_user']['cells']:,} cell(s) of the per-user principal sets, "
             f"whose scopes this report replaces by counts (Per-user principal sets, below)."
             if doc.get("shareable") and doc.get("per_user") else ""), "",
          "A day that is not `covered` reads 'not evaluable' for any query over it, never 'none'. A covered cell "
          "with qualifiers is 'covered, with limits'.", ""]
    for s in cv["scopes"]:
        L.append(f"### {_clean(s['scope'])}")
        L.append("")
        for r in s["runs"]:
            when = r["from_day"] if r["days"] == 1 else f"{r['from_day']} to {r['to_day']} ({r['days']} days)"
            text = r["code"] + (f", cause {r['cause']}" if r["cause"] else "") + (
                f", with {', '.join(r['qualifiers'])}" if r["qualifiers"] else "")
            L.append(f"- {when}: {text}" + (f" [{', '.join(r['basis'])}]" if r["basis"] else ""))
        L.append("")
    if doc.get("principals"):
        L += ["### Per-user principal sets", "",
              "Each user of the graph.user_licenses snapshot has an owner principal set named by its pseudonym (an "
              "HMAC under the case's own key), with the user's UAL retention class in its cells.", "",
              "| Pseudonym | Retention class | Domain type | Domain |", "|---|---|---|---|"]
        for p in doc["principals"]:
            L.append(f"| {p['token']} | {_cell(p['retention_class'])} | {p['domain_type']} | {_cell(p['domain'])} |")
        L.append("")
    elif doc.get("principals_not_built"):
        L += ["### Per-user principal sets", "", f"Not built: {_clean(doc['principals_not_built'])}.", ""]
    if doc.get("per_user"):
        pu = doc["per_user"]
        L += ["### Per-user principal sets", "",
              f"{pu['principal_sets']:,} per-user principal set(s), counted here without their pseudonyms: by domain "
              f"type " + (", ".join(f"{n:,} {k}" for k, n in pu["by_domain_type"].items()) or "none")
              + "; by retention class " + (", ".join(f"{n:,} {k}" for k, n in pu["by_retention_class"].items())
                                          or "none")
              + "; user-days by code " + (", ".join(f"{n:,} {k}" for k, n in pu["user_days_by_code"].items())
                                          or "none") + ".", ""]
    L += ["## Deadlines", ""]
    for d in doc["deadlines"]:
        for p in d["parts"]:
            left = f", {p['whole_days_left']:,} whole day(s) left" if "whole_days_left" in p else ""
            L.append(f"- {d['family']} {d['license_class']}: the window from {p['from_utc']} to {p['to_utc']} leaves "
                     f"retention from {p['leaves_from_utc']}, gone by {p['gone_by_utc']} ({p['state']}{left})"
                     + (f" [{', '.join(d['basis'])}]" if d["basis"] else ""))
    if not doc["deadlines"]:
        L.append("- none")
    L += ["", "## Field availability", ""]
    for f in doc["field_availability"]:
        L.append(f"- Evidence {f['evidence_id']}: " + "; ".join(
            f"{_cell(x['field'])} " + ", ".join(f"{_clean(k, 40)} {n:,}" for k, n in x["states"].items())
            for x in f["fields"]))
    if not doc["field_availability"]:
        L.append("- Every field of every entry is populated.")
    L += ["", "## Caps and truncation", ""]
    for x in doc["caps"]:
        basis = "; ".join(_code(b) for b in x["cap_basis"]) or "no basis recorded"
        L.append(f"- Evidence {x['evidence_id']}: {_cell(x['cap_state'])}: {basis}")
    L += ["", "## What the evidence cannot show", ""]
    for x in doc["cannot_show"]:
        L.append(f"- {_clean(x['scope'])}: {', '.join(x['codes'])} on {x['days']:,} of {x['of_days']:,} day(s); an "
                 f"empty query over those days is not evaluable, never 'none'")
    if not doc["cannot_show"]:
        L.append("- No cell is not_observable, not_recording, expired or not established.")
    for lb in doc["labels"]:
        L.append(f"- Evidence {lb['evidence_id']}: {_clean(lb['label'])}")
    for r in doc["recognized"]:
        L.append(f"- Evidence {r['evidence_id']}: recognized as {_code(r['collector'])} output and not read; "
                 + ("the unheld moments of its requested window carry collector_unknown"
                    if r.get("collector_unknown") is None else f"it adds no qualifier: {r['collector_unknown']}"))
    L += ["", "## P0 checklist", ""]
    for s in doc["p0"]:
        L.append(f"### {s['id']}: {STATE_TEXT[s['state']]}")
        L.append("")
        if s["text"]:
            L.append(s["text"])
            L.append("")
            L.append(f"- Answered by: {s['answered_by']}")
        L.append(f"- {'Reason' if s['state'] == NOT_DECLARED else 'In this case'}: {s['reason']}")
        if s["note"]:
            L.append(f"- Note: {s['note']}")
        if s["references"]:
            L.append("- References: " + ", ".join(_code(r) for r in s["references"]))
        L.append("")
    L += ["## Method", "",
          "- Coverage cells are computed as `m365 coverage` computes them: per family, export path, record class, "
          "principal set and UTC day of the incident window, the first code in the design's order that applies to "
          "any moment of the day.",
          "- P0 states: answered when the evidence or a statement of `m365 declare` in force establishes every part "
          "of the step, open when nothing does, answered with limits otherwise; a reason that rests on a statement "
          "says 'stated by analyst, not reproduced'.",
          ("- No user principal name, address, display name, device name, pseudonym or tenant ID is in this "
           "shareable report: evidence entries are named by their id, and principal sets by their tokens."
           if doc.get("shareable") else
           "- No user principal name, address, display name or device name is in this report: evidence entries are "
           "named by their id and principal sets by their tokens; the identity gate replaces a display or device "
           "name of the case by its pseudonym, and refuses a report that would hold an address."),
          "- P0-9 is not declared. The Prefer-header rule of the Graph lists rests on the pages of "
          "knowledge/m365/evolvable_enums.json: " + ", ".join(_code(u, 300) for u in _evolvable_sources()) + ".",
          f"- Audit chain head when this report was generated: entry {head[0]}, hash `{head[1]}`. Check a shared "
          f"copy with `valkyrie-ir verify CASE --expect-head {head[1]}` (the report's own entry follows it).", ""]
    L.append(references.render_markdown(catalog.references()))
    return "\n".join(L).rstrip("\n") + "\n"


def _evolvable_sources() -> list:
    from valkyrie_ir.knowledge import dated
    return [s.url for s in dated.m365("evolvable_enums").sources]


# ----- the shareable report -----------------------------------------------------------------------------------------

SHAREABLE_PREFIX = "m365-shareable"
CSV_TABLES = ("coverage", "p0", "evidence")


def shareable(doc: dict) -> dict:
    """The shareable document of a full one (module docstring): no tenant ID, no declaration value it conflicts on,
    and the per-user principal sets counted by domain type and retention class (Q60), without their pseudonyms."""
    import copy
    d = copy.deepcopy(doc)
    d["kind"], d["shareable"] = "m365-report-shareable", True
    c = d["case"]
    c.pop("tenant_id", None)
    c.pop("tenant_basis", None)
    c["declarations"].pop("tenant_id", None)
    c["conflicts"] = [{"declaration": x["declaration"]} for x in c["conflicts"]]
    owners = [s for s in d["coverage"]["scopes"] if s["principal_set"]["kind"] == "owner"]
    d["coverage"]["scopes"] = [s for s in d["coverage"]["scopes"] if s["principal_set"]["kind"] != "owner"]
    by_code: dict = {}
    for s in owners:
        for r in s["runs"]:
            by_code[r["code"]] = by_code.get(r["code"], 0) + r["days"]
    principals = d.pop("principals", None) or []
    owner_labels = {s["scope"] for s in owners}
    d["cannot_show"] = [x for x in d["cannot_show"] if x["scope"] not in owner_labels]

    def count(key):
        out: dict = {}
        for p in principals:
            out[p[key]] = out.get(p[key], 0) + 1
        return dict(sorted(out.items()))
    if not principals:
        return d
    d["per_user"] = {"principal_sets": len(principals), "cells": sum(by_code.values()),
                     "by_domain_type": count("domain_type"),
                     "by_retention_class": count("retention_class"),
                     "user_days_by_code": {k: by_code[k] for k in coverage.CODES if k in by_code}}
    return d


def _csv_text(columns: list, rows: list) -> str:
    import csv
    import io
    from valkyrie_ir.sendgrid.report import _safe_cell
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow([_safe_cell(c) for c in columns])
    for r in rows:
        w.writerow([v if isinstance(v, (int, float)) and not isinstance(v, bool) else _safe_cell(
            "" if v is None else ("yes" if v is True else "no") if isinstance(v, bool) else
            "; ".join(map(str, v)) if isinstance(v, list) else v) for v in r])
    return buf.getvalue()


def csv_tables(sdoc: dict) -> dict:
    """{table: (columns, rows)} of the shareable document: the coverage runs, the P0 states and the entries."""
    cov_cols = ["scope", "family", "path", "record_class", "principal_set", "from_day", "to_day", "days", "code",
                "cause", "qualifiers", "basis"]
    cov_rows = []
    for s in sdoc["coverage"]["scopes"]:
        ps = s["principal_set"]
        who = ps["kind"] if ps["kind"] == "tenant" else f"{ps['kind']} {', '.join(ps['members'])}"
        for r in s["runs"]:
            cov_rows.append([s["scope"], s["family"], s["path"], s["record_class"], who, r["from_day"], r["to_day"],
                             r["days"], r["code"], r["cause"], r["qualifiers"], r["basis"]])
    p0_cols = ["step", "state", "reason", "answered_by", "references", "note"]
    p0_rows = [[p["id"], p["state"], p["reason"], p["answered_by"], p["references"], p["note"]] for p in sdoc["p0"]]
    ev_cols = list(sdoc["evidence"][0]) if sdoc["evidence"] else ["evidence_id"]
    ev_rows = [[e.get(k) for k in ev_cols] for e in sdoc["evidence"]]
    return {"coverage": (cov_cols, cov_rows), "p0": (p0_cols, p0_rows), "evidence": (ev_cols, ev_rows)}


# ----- writing ------------------------------------------------------------------------------------------------------

def _suffix(case, stamp: str, names=((REPORT_PREFIX, ".md"), (REPORT_PREFIX, ".json"))) -> str:
    from valkyrie_ir.case import CaseError
    for n in range(1, 1000):
        sfx = "" if n == 1 else f"_{n:02d}"
        if not any(os.path.lexists(case.reports_dir / f"{p}-{stamp}{sfx}{x}") for p, x in names):
            return sfx
    raise CaseError(f"too many reports named {REPORT_PREFIX}-{stamp}; wait a second and run the report again")


def write(case, doc: dict, stamp: str, head: tuple, gate=None, shareable_too: bool = False, forbid=()) -> list:
    """Write the Markdown and JSON files (and, with ``shareable_too``, the shareable Markdown, JSON and CSV tables)
    through Case.guard_output, never overwriting one. Every text is built and gated first (module docstring): the
    full report in mask mode, the shareable files in refuse mode (the gate's ``forbid``, the tenant IDs; ``forbid``
    here only when no gate is given); a document that
    still holds an address, or a gate refusal, writes nothing. A failure after the first file removes what was
    written."""
    from valkyrie_ir import references
    from valkyrie_ir.case import CaseError
    from valkyrie_ir.m365 import identity_gate
    if gate is not None:
        doc = gate.mask(doc, "the m365 report")
    js = dict(doc, generated_utc=stamp, audit_head_before_report={"seq": head[0], "hash": head[1]},
              vendor_documentation=references.render_json(catalog.references()))
    jtext = json.dumps(js, indent=2, ensure_ascii=True) + "\n"
    mtext = markdown(doc, stamp, head)
    if gate is not None:
        mtext = gate.mask_text(mtext, "the m365 report")
    for text in (jtext, mtext):
        if ADDRESS.search(text):
            raise CaseError("refusing to write the m365 report: it holds an address; nothing was written")
    files = [(REPORT_PREFIX, ".json", jtext), (REPORT_PREFIX, ".md", mtext)]
    if shareable_too:
        sdoc = shareable(doc)
        sjs = dict(sdoc, generated_utc=stamp, audit_head_before_report={"seq": head[0], "hash": head[1]},
                   vendor_documentation=references.render_json(catalog.references()))
        smd = markdown(sdoc, stamp, head)
        tables = csv_tables(sdoc)
        check = gate if gate is not None else identity_gate.Gate(os.urandom(32), {}, forbid)
        try:
            check.check(sjs, "the shareable m365 report")
            check.check(smd, "the shareable m365 report")
            for name, (cols, rows) in tables.items():
                check.check([cols] + rows, f"the shareable m365 report's {name} table")
        except identity_gate.GateRefusal as e:
            raise CaseError(str(e)) from None
        stext = json.dumps(sjs, indent=2, ensure_ascii=True) + "\n"
        for text in (stext, smd):
            if ADDRESS.search(text):
                raise CaseError("refusing to write the shareable m365 report: it holds an address; nothing was "
                                "written")
        files += [(SHAREABLE_PREFIX, ".json", stext), (SHAREABLE_PREFIX, ".md", smd)]
        files += [(SHAREABLE_PREFIX, f"-{name}.csv", _csv_text(*tables[name])) for name in CSV_TABLES]
    sfx = _suffix(case, stamp, [(p, x) for p, x, _ in files])
    written = []
    try:
        for prefix, ext, text in files:
            path = case.guard_output(case.reports_dir / f"{prefix}-{stamp}{sfx}{ext}")
            with open(path, "x", encoding="utf-8", newline="") as f:
                written.append(path)
                f.write(text)
    except BaseException:
        for p in written:
            try:
                p.unlink()
            except OSError:
                pass
        raise
    return written
