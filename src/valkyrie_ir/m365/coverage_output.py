"""What ``m365 coverage`` computes, prints and writes (design sections 3, 6.5 and 7): the coverage cells of the case's
incident window from valkyrie_ir.m365.coverage_rules, combined by valkyrie_ir.coverage; the deadlines against the time
the command runs; what the evidence cannot show; and the inputs the rules read (snapshots, declarations, entries).

**Output.** The detection banner; the window with the basis of each end; the cells grouped as asked (``--by source``:
per scope, consecutive days with the same code, cause and qualifiers as one run; ``--by day``: per day, the scopes;
``--by user``: per principal set: ``tenant``, a filtered file's ``user_filter filter.e<id>``, or a user's ``owner``
set named by its pseudonym (``user-`` and 12 hex characters, valkyrie_ir.pseudonyms), listed among the inputs with its
retention class, domain type and domain); the deadlines; what the evidence cannot show (the ``not_observable``, ``not_recording``
and not-established cells, with their basis); the inputs; the result file. Every printed text that comes from the case
is escaped (valkyrie_ir.m365.pack.safe). No user principal name, address, display name or device name is printed or
written: the cells name scopes, codes and pseudonymous principal-set tokens, and the inputs counts; ``m365 coverage``
passes every printed line and the result document through the identity gate (valkyrie_ir.m365.identity_gate), which
replaces a display or device name of the case by its pseudonym and refuses an address.

**Status** (``status``): ``covered`` when every cell is covered without qualifiers, no entry carries a limit outside
the cells, no declaration conflicts with the evidence and the per-user cells were not left out for their number
(``principals_limit``, Q70); ``not_covered`` (or ``covered_with_limits``) otherwise;
never ``covered`` for a case without cells. The command exits 0 only for ``covered``.
"""

from valkyrie_ir import coverage
from valkyrie_ir.m365 import coverage_rules

BY = ("source", "user", "day")
CANNOT_SHOW = ("not_observable", "not_recording", "recording_not_established", "retention_not_established", "expired")


def compute(case, con, now) -> tuple:
    """(Coverage, facts) of the case's incident window; raises coverage.WindowNotEvaluable without one."""
    window = coverage.case_window(case.data)
    got = coverage_rules.assess(case, con, window)
    cov = coverage.assess(got["rules"], window, now)
    return cov, got["facts"]


def status(cov, facts) -> str:
    s = cov.status()
    limits = any(e["limits_outside_cells"] for e in facts["entries"])
    if s == "covered" and (limits or facts["conflicts"] or facts.get("principals_limit")):
        return "covered_with_limits"
    return s


def scope_label(c: dict) -> str:
    ps = c["principal_set"]
    who = ps["kind"] if ps["kind"] == "tenant" else f"{ps['kind']} {', '.join(ps['members'])}"
    return f"{c['family']} {c['path']} {c['record_class']} ({who})"


def _runs(cells):
    """[(first day, last day, n, cell)] of consecutive days of one scope with the same code, cause and qualifiers."""
    out = []
    for c in cells:
        key = (c["code"], c["cause"], tuple(c["qualifiers"]))
        if out and out[-1][4] == key:
            first, _, n, cell, k = out[-1]
            out[-1] = (first, c["day"], n + 1, cell, k)
        else:
            out.append((c["day"], c["day"], 1, c, key))
    return [r[:4] for r in out]


def _say(cell) -> str:
    text = coverage.describe(cell)
    return text + (f" [{', '.join(cell['basis'])}]" if cell.get("basis") else "")


def lines(cov, facts, by: str, now) -> list[str]:
    from valkyrie_ir.m365.pack import safe
    w = cov.window
    days = len({c["day"] for c in cov.cells})
    out = [coverage.NO_DETECTIONS,
           f"Incident window: {coverage.iso(w.start)} ({w.start_basis}) to {coverage.iso(w.end)} ({w.end_basis}), "
           f"{days:,} UTC day(s)",
           f"Status: {status(cov, facts)} ({len(cov.cells):,} cells)", ""]
    scopes: dict[str, list] = {}
    for c in cov.cells:
        scopes.setdefault(scope_label(c), []).append(c)
    if by == "day":
        out.append("Coverage cells by day:")
        per_day: dict[str, list] = {}
        for c in cov.cells:
            per_day.setdefault(c["day"], []).append(c)
        for d in sorted(per_day):
            out.append(f"  {d}")
            out += [f"    {safe(scope_label(c))}: {_say(c)}" for c in per_day[d]]
    else:
        groups: dict[str, list] = {}
        for label, cells in scopes.items():
            ps = cells[0]["principal_set"]
            key = ("principal set " + (ps["kind"] if ps["kind"] == "tenant" else
                                       f"{ps['kind']} {', '.join(ps['members'])}")
                   if by == "user" else cells[0]["family"])
            groups.setdefault(key, []).append((label, cells))
        out.append(f"Coverage cells by {by}:")
        for key in sorted(groups):
            out.append(f"  {safe(key)}")
            for label, cells in groups[key]:
                out.append(f"    {safe(label)}")
                for first, last, n, cell in _runs(cells):
                    when = first if n == 1 else f"{first} to {last} ({n} days)"
                    out.append(f"      {when}: {_say(cell)}")
    out += ["", f"Deadlines (computed against the time the command ran, {coverage.iso(cov.computed_against_utc)}):"]
    for d in cov.deadlines:
        for p in d["parts"]:
            left = f", {p['whole_days_left']:,} whole day(s) left" if "whole_days_left" in p else ""
            out.append(f"  {d['family']} {d['license_class']}: the window from {p['from_utc']} to {p['to_utc']} "
                       f"leaves retention from {p['leaves_from_utc']}, gone by {p['gone_by_utc']} ({p['state']}{left})"
                       + (f" [{', '.join(d['basis'])}]" if d["basis"] else ""))
    out += ["", "What the evidence cannot show:"]
    shown = 0
    for label, cells in scopes.items():
        bad = sorted({c["code"] for c in cells if c["code"] in CANNOT_SHOW}, key=coverage.CODES.index)
        if bad:
            shown += 1
            n = sum(1 for c in cells if c["code"] in CANNOT_SHOW)
            out.append(f"  {safe(label)}: {', '.join(bad)} on {n:,} of {len(cells):,} day(s); an empty query over "
                       f"those days is not evaluable, never 'none'")
    if not shown:
        out.append("  no cell is not_observable, not_recording, expired or not established")
    for lb in facts["labels"]:
        out.append(f"  evidence {lb['evidence_id']}: {lb['label']}")
    for e in facts["entries"]:
        if e["limits_outside_cells"]:
            out.append(f"  evidence {e['evidence_id']}: {', '.join(safe(q) for q in e['limits_outside_cells'])} "
                       f"(a limit of the entry that its cells do not carry as a qualifier)")
    for r in facts["recognized"]:
        w = r.get("requested_window")
        tail = (f"the unheld moments of its requested window ({w['start_utc']} to {w['end_utc']}) carry "
                f"collector_unknown" if r.get("collector_unknown") is None and w else
                f"it adds no qualifier: {r.get('collector_unknown')}")
        out.append(f"  evidence {r['evidence_id']}: recognized as {safe(r['collector'])} output and not read; its "
                   f"records are in no cell, and {tail}")
    for c in facts["conflicts"]:
        out.append(f"  declaration conflict, {c['declaration']} {c['stated']}: {c['evidence']}")
    inp = facts["inputs"]
    out += ["", "Inputs read:",
            f"  Entra edition: {inp['entra_edition']['class'] or 'not established'} ({inp['entra_edition']['basis']})",
            f"  auditing at collection: {inp['auditing_at_collection']['state']} "
            f"({safe(inp['auditing_at_collection']['reason'])})",
            f"  mailbox auditing at collection: {inp['mailbox_auditing_at_collection']['state']} "
            f"({safe(inp['mailbox_auditing_at_collection']['reason'])})",
            f"  Defender for Office 365: plan 1 or 2 {inp['defender_for_office_365']['plan1']}, plan 2 "
            f"{inp['defender_for_office_365']['plan2']} ({safe(inp['defender_for_office_365']['reason'])})",
            "  per-user UAL retention: " + (", ".join(f"{n:,} {k}" for k, n in inp["user_retention"].items())
                                            or "no user license snapshot"),
            f"  federated domains in the domains snapshot: {inp['federated_domains']:,}",
            "  per-user principal sets (owner, by pseudonym): " + (", ".join(
                f"{p['token']} {p['retention_class']} ({p['domain_type']}"
                + (f" {safe(p['domain'])})" if p.get("domain") else ")") for p in facts.get("principals") or ())
                or safe(facts.get("principals_not_built") or "none (no graph.user_licenses snapshot)")),
            "  snapshots: " + (", ".join(f"{k} {v['completeness']}" for k, v in inp["snapshots"].items()) or "none")]
    return out


def document_extra(cov, facts) -> dict:
    return {"pack": "m365", "pack_status": status(cov, facts), "facts": facts}
