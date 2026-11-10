"""Render the SendGrid analysis as Markdown, JSON and CSV.

Report rules:
- The recipient column is never listed: recipients appear only as counts and domains. Recipient details in text
  are masked by lookup in the case's recipient name set (see privacy.py): in subjects, bounce reasons, From local
  parts and display names a recipient mailbox name becomes ``<rcpt-mailbox>``, a part of one used as a name
  ``<rcpt-name>``, and an e-mail-like token ``<email>``, the same way in every row; in From domains and link hosts
  only full names, name pairs and the names and domain of the recipients a domain was made for are masked. A From
  address equal to the same record's recipient is withheld; one that is a recipient address anywhere in the case is
  shown as ``<recipient address>@domain`` (the restricted export lists it); other From addresses are shown with
  recipient
  names in the local part and domain masked, because they are the sender identity.
- Every output is checked by the privacy gate (privacy.Gate) before it is hashed and recorded: a recipient address in
  any normalized form refuses the report and deletes its files; a recipient name left outside a mask is masked in
  place. The preamble states how many recipient addresses the gate checked against, and when an export without a
  recipient column was let through with --no-recipient-column, that recipient masking was off for it.
- Attacker-controllable strings (subjects, senders, reasons, links, domains) are shown inside code spans, stripped
  of control, format and line/paragraph-separator characters, pipe-escaped and length-limited; link and recipient
  domains are defanged, and link domains are shown in their IDNA ASCII (xn--) form next to the Unicode form.
- Every list shows "N of M"; the complete lists are in the CSV files next to the report, written straight from the
  store in batches. A value that cannot be computed because a column is absent is "n/a" in the Markdown, null in
  the JSON, and an empty cell under a header marked "(n/a: ...)" in the CSV, never a zero.
- CSV cells (including the header row) that a spreadsheet could treat as a formula are neutralized.
- Outputs are created, never overwritten: a second report in the same second gets a "_02" suffix (which sorts
  after the first).
"""

import csv
import json
import os
import re
import sys
import unicodedata
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path

from valkyrie_ir import __version__
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.sendgrid.analyze import DAILY_SHOWN, HOURLY_SHOWN, NO_DOMAIN, RCPT_MASK, WITHHELD

_FORMULA = ("=", "+", "-", "@", "\t", "\r")
_SEGMENT_TRIGGER = re.compile(r"([;,])(\s*)([=+\-@])")
_STRIP = ("Cc", "Cf", "Zl", "Zp")   # controls (C0 and C1), format (bidi, soft hyphen, ALM), line/paragraph separators
_DOTS = str.maketrans({".": "[.]", "。": "[.]", "．": "[.]", "｡": "[.]"})
BATCH = 50_000


def clean(s, limit: int = 120) -> str:
    """Replace control, format and separator characters (Unicode Cc/Cf/Zl/Zp) and cap the length."""
    if s is None:
        return ""
    s = "".join(" " if unicodedata.category(ch) in _STRIP else ch for ch in str(s))
    if len(s) > limit:
        s = s[:limit] + " …[truncated]"
    return s


def code(s, limit: int = 120) -> str:
    s = clean(s, limit).replace("`", "'").replace("|", "\\|")
    return f"`{s}`" if s.strip() else "*(empty)*"


def defang(s) -> str:
    return code(str(s).translate(_DOTS), 200) if s else "*(empty)*"


def num(n) -> str:
    return "" if n is None else f"{n:,}" if isinstance(n, int) else str(n)


def cnt(n) -> str:
    """A count cell: n/a when the count could not be computed (an absent column)."""
    return "n/a" if n is None else num(n)


def lb(n, r: dict) -> str:
    """An event-based count cell: n/a when none of the row's records allows it, '≥ N' (a lower bound) when some of
    them come from exports without an event column."""
    if n is None:
        return "n/a"
    return ("≥ " if r.get("records_without_event") else "") + num(n)


def _table(headers: list[str], rows: list[list]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return out


_STRIP_TABLE: dict[int, str] = {}
_PLAIN = (int, float, bool, type(None), datetime, date, Decimal)   # cell types written as they are


def _strip_table() -> dict[int, str]:
    """str.translate table replacing every Cc/Cf/Zl/Zp character except tab with a space (built on first use)."""
    if not _STRIP_TABLE:
        _STRIP_TABLE.update({cp: " " for cp in range(sys.maxunicode + 1)
                             if cp != 9 and unicodedata.category(chr(cp)) in _STRIP})
    return _STRIP_TABLE


def _safe_cell(v):
    if isinstance(v, (list, dict)):
        v = json.dumps(v, ensure_ascii=True, default=str)
    if isinstance(v, str):
        if not (v.isascii() and v.isprintable()):   # printable ASCII holds none of those characters
            v = v.translate(_strip_table())
        if "," in v or ";" in v:
            v = _SEGMENT_TRIGGER.sub(lambda m: f"{m.group(1)}{m.group(2)}'{m.group(3)}", v)
        if v.startswith(_FORMULA):
            v = "'" + v
    return v


def _header(columns: list[str], na: dict | None, empty: dict | None = None) -> list[str]:
    """Column names, with '(n/a: reason)' on a column whose source field no export has and '(empty: reason)' on one
    whose source field exists but is empty in every record."""
    na, empty = na or {}, empty or {}
    return [f"{c} (n/a: {na[c]})" if c in na else f"{c} (empty: {empty[c]})" if c in empty else c for c in columns]


def write_csv_rows(case: Case, path: Path, columns: list[str], batches, na: dict | None = None,
                   empty: dict | None = None) -> Path:
    path = case.guard_output(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "x", newline="", encoding="utf-8") as f:   # never overwrite an earlier output
        w = csv.writer(f)
        w.writerow([_safe_cell(c) for c in (_header(columns, na, empty) or ["(no rows)"])])
        for batch in batches:
            w.writerows([v if type(v) in _PLAIN else _safe_cell(v) for v in r] for r in batch)
    return path


def write_csv(case: Case, path: Path, rows: list[dict], na: dict | None = None) -> Path:
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return write_csv_rows(case, path, cols, [[[r.get(c) for c in cols] for r in rows]], na)


def write_query(case: Case, con, path: Path, sql: str, na: dict | None = None, empty: dict | None = None) -> Path:
    cur = con.execute(sql)
    cols = [d[0] for d in cur.description]

    def batches():
        while True:
            chunk = cur.fetchmany(BATCH)
            if not chunk:
                return
            yield chunk
    return write_csv_rows(case, path, cols, batches(), na, empty)


def _strip_for_json(a: dict) -> dict:
    """The JSON report: inventories capped at top N with totals, series capped, evidence without raw header cells."""
    from valkyrie_ir.sendgrid import targeting_report
    js = dict(a)
    js["evidence"] = [{k: v for k, v in e.items() if k not in ("header", "column_notes")} for e in a["evidence"]]
    s = dict(a["summary"])
    for k in ("minute_sql", "implausible_sql"):
        s.pop(k, None)
    s["inventories"] = {k: {"total": v["total"], "top": v["rows"],
                            "not_evaluable_columns": v.get("not_evaluable_columns", {}),
                            **({"empty_columns": v["empty_columns"]} if v.get("empty_columns") else {}),
                            **({"empty": v["empty"]} if v.get("empty") else {})}
                        for k, v in s["inventories"].items()}
    s["hourly"] = s["hourly"] if len(s["hourly"]) <= HOURLY_SHOWN else None
    s["daily"] = s["daily"][:DAILY_SHOWN]
    js["summary"] = s
    if a.get("targeting"):
        js["targeting"] = targeting_report.strip_for_json(a["targeting"])
    for p in _packs(a):
        strip = getattr(p, "strip_for_json", None)
        if strip is not None:
            js[p.KEY] = strip(a[p.KEY])
    return js


def _packs(a: dict) -> list:
    """The pack modules that have a block in the analysis ``a``, in report order."""
    from valkyrie_ir.sendgrid import sources
    have = a.get("packs") or []
    return [p for p in sources.analysis_packs() if p.KEY in have] if have else []


def _pack_lines(a: dict, top: int, where: str) -> list[str]:
    """The Markdown lines the packs add at ``where`` (sources.REPORT_PLACES)."""
    out: list[str] = []
    for p in _packs(a):
        render = getattr(p, "render", None)
        if render is not None:
            out += render(a[p.KEY], top, where)
    return out


def _unique_suffix(case: Case, stamp: str) -> str:
    """'' or '_NN' so that no output of an earlier report has the same name (and names sort in run order)."""
    for n in range(1, 1000):
        sfx = "" if n == 1 else f"_{n:02d}"
        names = (case.results_dir / f"sendgrid-{stamp}{sfx}", case.reports_dir / f"sendgrid-triage-{stamp}{sfx}.md",
                 case.reports_dir / f"sendgrid-triage-{stamp}{sfx}.json")
        if not any(os.path.lexists(p) for p in names):
            return sfx
    raise CaseError(f"too many reports named sendgrid-{stamp}; wait a second and run the report again")


def write_outputs(case: Case, con, a: dict, stamp: str, audit_head: tuple[int, str]) -> list[Path]:
    from valkyrie_ir.sendgrid import targeting_report
    s = a["summary"]
    sfx = _unique_suffix(case, stamp)
    res = case.guard_output(case.results_dir / f"sendgrid-{stamp}{sfx}")
    res.mkdir(parents=True)   # fails if it appeared meanwhile: outputs are never overwritten
    na_series = s["series"]["not_evaluable_columns"]
    outs = [write_query(case, con, res / "minute_series.csv", s["minute_sql"], na_series)]
    for name, inv in s["inventories"].items():
        outs.append(write_query(case, con, res / f"{name}.csv", inv["sql"], inv.get("not_evaluable_columns"),
                                inv.get("empty_columns")))
    outs.append(write_csv(case, res / "hourly.csv", s["hourly"], na_series))
    outs.append(write_csv(case, res / "daily.csv", s["daily"], na_series))
    outs.append(write_csv(case, res / "events.csv", s["events"]))
    outs.append(write_query(case, con, res / "implausible_timestamps.csv", s["implausible_sql"]))
    gaps = [{"evidence_id": c["evidence_id"], **g} for c in a["coverage"] for g in c["empty_minute_ranges"]]
    outs.append(write_csv(case, res / "empty_minute_ranges_per_export.csv", gaps))
    outs.append(write_csv(case, res / "empty_minute_ranges_all_exports.csv",
                          a["cross_file"]["combined_empty_minute_ranges"]))
    pop = []
    for c in a["coverage"]:
        for f in c["field_population"]:
            for field, st in f["fields"].items():
                pop.append({"evidence_id": c["evidence_id"], "event": f["event"], "records": f["records"],
                            "field": field, **st})
    outs.append(write_csv(case, res / "field_population.csv", pop))
    rej = [{"evidence_id": c["evidence_id"], **r} for c in a["coverage"] for r in c["rejected_lines"]]
    outs.append(write_csv(case, res / "rejected_records.csv", rej))
    if a["reconciliation"]:
        outs.append(write_csv(case, res / "stats_reconciliation.csv", a["reconciliation"]["rows"]))
    if a.get("targeting"):
        outs += targeting_report.write_outputs(case, con, a["targeting"], res)
    for p in _packs(a):
        tables = getattr(p, "write_tables", None)
        if tables is not None:
            outs += tables(case, con, a[p.KEY], res)

    js = _strip_for_json(a)
    js["tool_version"] = __version__
    js["generated_utc"] = stamp
    js["audit_head_before_report"] = {"seq": audit_head[0], "hash": audit_head[1]}
    jpath = case.guard_output(case.reports_dir / f"sendgrid-triage-{stamp}{sfx}.json")
    with open(jpath, "x", encoding="utf-8") as f:
        json.dump(js, f, indent=2, ensure_ascii=True, default=str)
        f.write("\n")
    outs.append(jpath)
    mpath = case.guard_output(case.reports_dir / f"sendgrid-triage-{stamp}{sfx}.md")
    with open(mpath, "x", encoding="utf-8") as f:
        f.write(render_markdown(case, a, stamp, res, audit_head))
    outs.append(mpath)
    # The privacy gate, before the outputs are hashed and recorded: a recipient address anywhere refuses the report
    # (its files are deleted); a recipient name left outside a mask is masked in place.
    from valkyrie_ir.sendgrid import analyze, privacy
    try:
        a["privacy_gate"] = analyze.recipient_names(con).gate().check(case, outs, "report")
    except privacy.PrivacyError:
        try:
            res.rmdir()
        except OSError:
            pass
        raise
    return outs


def _absent(avail: dict, *fields) -> str | None:
    """'not in this export' text when every export lacks one of the fields."""
    missing = [f for f in fields if avail[f]["state"] == "none"]
    return f"Not in this export (no {', '.join(missing)} column)." if missing else None


def _partial(avail: dict, *fields) -> str:
    notes = [f"{f} is missing from evidence {', '.join(map(str, avail[f]['missing_in']))}"
             for f in fields if avail[f]["state"] == "some"]
    if not notes:
        return ""
    ev = (" (≥ marks a lower bound, from a row that also holds records without an event column, and n/a a count "
          "that none of the row's records allows)" if "event" in fields and avail["event"]["state"] == "some" else "")
    return f" Note: {'; '.join(notes)}, so counts that need it cover the other exports only{ev}."


def _na_note(inv: dict) -> str:
    na = inv.get("not_evaluable_columns") or {}
    if not na:
        return ""
    by_reason: dict[str, list[str]] = {}
    for col, why in na.items():
        by_reason.setdefault(why, []).append(col)
    return " " + " ".join(f"n/a ({', '.join(cols)}): {why}." for why, cols in by_reason.items())


def _section(L, title: str, inv: dict, top: int, avail: dict, fields: tuple, headers: list, row_fn,
             partial: tuple = ()) -> None:
    absent = _absent(avail, *fields)
    if absent:
        L.append(f"{title} {absent}\n")
        return
    rows = inv["rows"][:top]
    note = (f"Showing {len(rows):,} of {inv['total']:,}." if inv["total"] else "None in the evidence.")
    L.append(f"{title} {note}{_na_note(inv)}{_partial(avail, *(fields + partial))}\n")
    if rows:
        L.extend(_table(headers, [row_fn(r) for r in rows]))
        L.append("")


def _api_keys_cell(r: dict) -> str:
    """API keys of an originating IP: the count, 'empty' when the column exists but none of the IP's records holds a
    key ID, n/a when none of them comes from an export with the column."""
    if r.get("api_keys") is not None:
        return num(r["api_keys"])
    return "empty" if r.get("api_key_id_values") == "empty in every record" else "n/a"


def _sender_names(r: dict) -> str:
    if r["from_addr"] == WITHHELD or str(r["from_addr"]).startswith(RCPT_MASK):
        return "withheld"
    if r.get("display_name"):
        return code(r["display_name"], 60)
    n = r.get("display_names") or 0
    return f"{n:,} different" if n else ""


def _domain_flags(r: dict) -> str:
    out = [clean(f, 80) for f in (r.get("idn_flags") or "").split("; ") if f]
    if (r.get("raw_forms") or 0) > 1:
        out.append(f"{r['raw_forms']:,} spellings merged")
    return "; ".join(out)


def _privacy_statement(a: dict) -> str:
    """The preamble's account of recipient privacy: what was masked, how many recipient addresses the privacy gate
    checked every output against, and whether masking was off for evidence without a recipient column."""
    pv = a.get("privacy") or {}
    n = pv.get("recipient_addresses_checked")
    off = pv.get("evidence_without_recipient_column") or []
    out = ("Recipient addresses are not listed: recipients appear as counts and domains, and every output was checked "
           + (f"for the case's {n:,} recipient address(es)" if n is not None else "for recipient addresses")
           + " before it was kept (a report holding one is refused). ")
    if off:
        ids = ", ".join(map(str, off))
        out += (f"**Recipient masking was off** for evidence {ids}, which has no column mapped to the recipient field "
                f"(the report was written with `--no-recipient-column`): "
                + ("no export has one, so no recipient address or name is masked or looked for, "
                   if not n else "its recipients are not among those addresses, so their addresses and names are "
                   "neither masked nor looked for, ")
                + "and every From local part is shown as `<masked>`. Treat the report as personal data. ")
    out += ("Recipient mailbox names are masked by lookup in the case's list of them (every local part, also "
            "without its '+tag', its parts joined, and two neighboring parts in either order): in subjects, bounce "
            "reasons, From local parts and display names a mailbox name becomes `<rcpt-mailbox>` and a part of one "
            "used as a name `<rcpt-name>`, in the same way in every row, so an ordinary word that equals a mailbox "
            "name is masked too. In From domains and link hosts only full names (of two or more parts), name pairs, "
            "and the names and domain of the recipients a domain was made for are masked, so indicator domains stay "
            "readable. Text that looks like an e-mail address becomes `<email>`. A From address equal to the same "
            "record's recipient is withheld, and one that is also a recipient address anywhere in the case is shown as "
            f"`{RCPT_MASK}@domain` (`valkyrie-ir sendgrid recipients` lists both in the restricted export). Subjects "
            "can still hold other personal data the sender wrote in them, such as a person's name that is not a "
            "recipient's name: treat them as personal data.")
    return out


def render_markdown(case: Case, a: dict, stamp: str, res: Path, audit_head: tuple[int, str]) -> str:
    from valkyrie_ir.sendgrid import targeting_report
    s, top = a["summary"], a["summary"]["top"]
    avail = s["field_availability"]
    inv = s["inventories"]
    t = s["totals"]
    L: list[str] = []
    w = L.append
    w(f"# SendGrid triage report: case {code(a['case_id'], 64)}\n")
    en = (a.get("targeting") or {}).get("enrichment")
    w(f"Generated {stamp} by valkyrie-ir {__version__} from the hashed exports listed in §2; "
      + ("no language model was involved" if not en else
         "no language model was involved except in §9, which holds imported model-generated enrichment")
      + f", and re-running on the same case gives the same tables. {_privacy_statement(a)} Full tables: "
      f"`{res.relative_to(case.root)}/`.\n")
    w("Strings shown as code (`like this`) come from the evidence and may be attacker-controlled. They are shown "
      "escaped and shortened, and domains are defanged. `n/a` means the value needs a column the exports do not "
      "have, or that none of the row's records has, or (in the timeline and §10) a period no export covers; it is "
      "not zero. `≥ N` is a lower bound: some of the row's records come from an export without the column, or (in "
      "the timeline) the period is covered only in part.\n")

    w("## 1. Read this first\n")
    items = a["headline_items"]
    if not any(i["attention"] for i in items):
        w("- No coverage problems were detected. That is not proof of completeness: see §12.")
    L += [f"- {i['text']}" for i in items]
    w("")

    w("## 2. Evidence\n")
    rows = []
    for e in a["evidence"]:
        window = (f"{e.get('requested_start') or '?'} to {e.get('requested_end') or '?'}"
                  if e.get("requested_start") or e.get("requested_end") else "not recorded")
        rows.append([e["evidence_id"], code(Path(e["path"]).name, 60), f"`{e['sha256']}`" if e.get("sha256") else "",
                     num(e.get("size_bytes")), e.get("source_type", ""), e.get("role", ""),
                     num(e.get("records_parsed")), num(e.get("records_rejected")), window,
                     code(e.get("filter"), 80) if e.get("filter") else "", clean(e.get("custody", ""), 120)])
    L += _table(["ID", "File", "SHA-256", "Bytes", "Source", "Role", "Parsed", "Rejected", "Requested window (UTC)",
                 "Export filter", "Custody"], rows)
    writable = [e["evidence_id"] for e in a["evidence"] if e.get("writable_at_intake")]
    if writable:
        w(f"\nEvidence {', '.join(map(str, writable))} was writable at intake. Make evidence read-only "
          f"(for example `chmod a-w FILE`) and re-run `valkyrie-ir verify` to confirm the hashes.")
    w("")

    w("## 3. Coverage per export\n")
    for c in a["coverage"]:
        w(f"### Evidence {c['evidence_id']}\n")
        e = c["edges"]
        cap = {"equal": "reached", "near": "nearly reached",
               "possible": "possibly reached (with the unaccounted lines)"}.get(c["cap"], "not reached")
        L += [
            f"- Records: {num(c['records_parsed'])} parsed, {num(c['records_rejected'])} rejected "
            f"({num(c['records_total'])} in total; export cap {cap}).",
            f"- Timestamps: {num(c['ts_unparsed'])} not parseable, {num(c['ts_implausible'])} implausible (before "
            f"2009 or two days or more after intake; excluded from every time-based result).",
            f"- Span of {c['span_basis']}: {c['first_utc'] or 'none'} to {c['last_utc'] or 'none'} (UTC). All events: "
            f"{c['all_events_first_utc'] or 'none'} to {c['all_events_last_utc'] or 'none'}"
            + (f"; {num(e['non_send_events_after_last_send'])} non-send event(s) after the last send"
               if e.get("non_send_events_after_last_send") else "") + ".",
            f"- Order: {c['sort_order']}; timestamp precision {', '.join(c['ts_precisions']) or 'unknown'}.",
            f"- Requested window: {e.get('requested_start_utc') or 'not recorded'} to "
            f"{e.get('requested_end_utc') or 'not recorded'}; missing part: **{e.get('missing')}**. Minute-gap "
            f"check: {c['gap_check']}.",
            f"- Export filter (the only basis for attributing these rows to a key when api_key_id is empty): "
            f"{code(c['filter'], 200) if c['filter'] else 'not recorded'}.",
            f"- Canonical fields not in this export: {', '.join(c['fields_not_in_export']) or 'none'}.",
        ]
        ls = c.get("line_stats") or {}
        if ls and not ls.get("final_newline"):
            w("- Note: the file's last line has no line break (neutral; it is counted).")
        gaps = c["empty_minute_ranges"]
        if gaps:
            shown = gaps[:top]
            w(f"\nMinutes without {c['span_basis']}. Showing {len(shown):,} of {len(gaps):,} range(s).\n")
            L += _table(["From (UTC)", "To (UTC)", "Minutes"], [[g["from_utc"], g["to_utc"], num(g["minutes"])]
                                                               for g in shown])
        if c["implausible_records"]:
            shown = c["implausible_records"][:top]
            w(f"\nRecords with an implausible timestamp (excluded from spans, gaps and series; all of them are in "
              f"`implausible_timestamps.csv`). Showing {len(shown):,} of {num(c['ts_implausible'])}.\n")
            L += _table(["Parsed record", "record_id", "Timestamp as exported", "Read as (UTC)"],
                        [[num(r["parsed_record"]), f"`{r['record_id'][:16]}…`", code(r["ts_raw"], 40),
                          r["read_as_utc"]] for r in shown])
        if c["rejected_lines"]:
            shown = c["rejected_lines"][:top]
            several = (f" ({num(c['records_rejected'])} records: some lines hold more than one)"
                       if c["records_rejected"] != len(c["rejected_lines"]) else "")
            w(f"\nRejected records, by {clean(c['reject_line_numbering'], 300)}. Showing {len(shown):,} of "
              f"{len(c['rejected_lines']):,}{several}.\n")
            L += _table(["Line", "Errors"], [[num(r["csv_line"]), ", ".join(r["errors"])] for r in shown])
        w("\nField population by event type (populated / empty; `n/a` = column not in this export):\n")
        fields = ["api_key_id", "credential_id", "originating_ip", "outbound_ip", "message_id", "recv_message_id"]
        prow = []
        for f in c["field_population"]:
            cells = []
            for fld in fields:
                st = f["fields"][fld]
                cells.append("n/a" if st["state"] == "not_in_export" else f"{st['populated']:,} / {st['empty']:,}"
                             + (f" ({st['absent']:,} without the key)" if st.get("absent") else ""))
            prow.append([code(f["event"], 40), num(f["records"])] + cells)
        L += _table(["Event", "Records"] + fields, prow or [["none", "0"] + [""] * len(fields)])
        w("")
    cf = a["cross_file"]
    if len(a["coverage"]) > 1 or cf["combined_empty_minute_ranges"] or cf["unrequested_ranges"] \
            or cf["not_evaluable_exports"] or cf["combined_check"]["state"] != "done":
        w("### All exports together\n")
        span = cf["combined_span"]
        w(f"- Duplicates across exports: {clean(cf['dedup']['note'], 1500)}.")
        if cf.get("unmatched_copies"):
            w(f"- Records that may be copies of records in another export but could not be matched (each copy is "
              f"counted; record and event counts can be too high by up to {num(cf['possible_double_count'])} in "
              f"all):\n")
            L += _table(["Kind", "Exports", "From (UTC)", "To (UTC)", "Records", "Too many at most"],
                        [[u["kind"], " / ".join(", ".join(map(str, s)) for s in u["sides"]), u["from_utc"],
                          u["to_utc"], num(u["records"]), num(u["upper_bound"])] for u in cf["unmatched_copies"]])
            w("")
        chk = cf["combined_check"]
        w(f"- Check for minutes with no {span['basis']} in any export: " +
          ("done, between {} and {} (bounded by the {}).".format(span["from_utc"], span["to_utc"], span["bounded_by"])
           if chk["state"] == "done" else f"**{chk['state']}**: {chk['reason']}."))
        for n in cf["not_evaluable_exports"]:
            w(f"- Evidence {n['evidence_id']} ({n['reason']}): " +
              (f"{n['from_utc']} to {n['to_utc']} (its {n['bounded_by']}) is not evaluable for sends and is not "
               f"reported as a gap." if n["from_utc"] else "no usable timestamps."))
        w("")
        gaps = cf["combined_empty_minute_ranges"]
        if gaps:
            shown = sorted(gaps, key=lambda g: (-g["minutes"], g["from_utc"]))[:top]
            w(f"Minutes between {span['from_utc']} and {span['to_utc']} with no {span['basis']} in any export "
              f"(longest first). Showing {len(shown):,} of {len(gaps):,} range(s).\n")
            L += _table(["From (UTC)", "To (UTC)", "Minutes"], [[g["from_utc"], g["to_utc"], num(g["minutes"])]
                                                               for g in shown])
            w("")
        if cf["unrequested_ranges"]:
            w("Time between the requested windows that no export asked for:\n")
            L += _table(["From (UTC)", "To (UTC)", "Minutes"], [[g["from_utc"], g["to_utc"], num(g["minutes"])]
                                                               for g in cf["unrequested_ranges"]])
            w("")
    L += _pack_lines(a, top, "coverage")

    w("## 4. Timeline\n")
    no_event = avail["event"]["state"] == "none"
    if avail["message_id"]["state"] == "none":
        messages = "not in this export (no message_id column)."
    else:
        messages = (f"{num(t['messages'])} distinct message IDs; "
                    + ("'processed' counts are not evaluable (no event column)." if no_event
                       else f"{num(t['messages_processed'])} with a 'processed' event.")
                    + _partial(avail, "message_id", "event"))
    if avail["email"]["state"] == "none":
        recipients = "not in this export (no email column)."
    else:
        recipients = (f"{num(t['recipients'])} distinct addresses; "
                      + ("'processed' counts are not evaluable (no event column)." if no_event
                         else f"{num(t['recipients_processed'])} on 'processed' events.")
                      + " Addresses are not listed." + _partial(avail, "email", "event"))
    L += [
        f"- Records analyzed (after removing cross-export duplicates): {num(t['records'])}; without a usable "
        f"timestamp: {num(t['records_without_time'])}"
        + (f" ({num(t['records_with_implausible_time'])} of them implausible, listed in §3)."
           if t["records_with_implausible_time"] else "."),
        f"- Span of usable timestamps: {t['first_utc'] or 'none'} to {t['last_utc'] or 'none'} (UTC).",
        f"- Messages: {messages}",
        "- Send requests: " + ("not in this export (no message_id or recv_message_id column)."
                               if t["request_keys"] is None
                               else f"{num(t['request_keys'])} distinct request keys, based on "
                                    f"{t['request_key_basis']}."),
        f"- Recipients: {recipients}",
    ]
    if no_event:
        w("- 'Processed' (send) results: not in this export (no event column). Every send-based figure below is "
          "n/a.")
    for label, title in (("first_processed", "First"), ("last_processed", "Last")):
        r = s["citations"].get(label)
        if r:
            lacks = r.get("not_in_record") or []
            # an activity export has columns; Email Logs and Event Webhook evidence has none to lack
            from valkyrie_ir.sendgrid import sources
            export = any(e.get("evidence_id") == r["evidence_id"] and sources.is_activity_entry(e)
                         for e in a["evidence"])

            def na(field: str) -> str:
                return (f"n/a (this record holds no {field} value)" if field in lacks else
                        f"n/a (no {field} column)" if export else "n/a (not in this evidence)")
            ip = na("originating_ip") if r["originating_ip"] is None else code(r["originating_ip"] or "(empty)", 60)
            mid = na("message_id") if r["message_id"] is None else code(r["message_id"], 80)
            w(f"- {title} 'processed' event: {r['ts_utc']} from {ip}; evidence {r['evidence_id']}, parsed record "
              f"#{num(r['ordinal'])}, timestamp as exported {code(r['ts_raw'], 40)}, message ID {mid}, record_id "
              f"`{r['record_id'][:16]}…` (`valkyrie-ir show`).")
    if s["peak_processed_minute"]:
        p = s["peak_processed_minute"]
        w(f"- Busiest minute: {p['minute']} with {num(p['processed'])} 'processed' events.")
    ser = s["series"]
    if ser["from_utc"]:
        fill = (f"The series runs from {ser['from_utc']} to {ser['to_utc']} (bounded by {ser['bounded_by']}); "
                f"outside it only periods with records are listed. Coverage says whether the exports cover a period "
                f"(§3): a covered period without records shows zeros; a period no export covers, for example after "
                f"a capped export's last record, shows n/a, because no export can show what happened then; a period "
                f"no export covers that still holds records (opens, clicks or deliveries that trail an export's "
                f"window) reads 'not covered, has records' and shows n/a for every count of 0; the counts of a "
                f"period that is not wholly covered are lower bounds (≥).")
    elif not t["records"] or t["first_utc"] is None:
        fill = ("No period is listed: " + ("the case holds no activity records." if not t["records"] else
                                           "no record has a usable timestamp."))
    else:
        fill = "Only periods with records are listed (the timestamps spread over more than 400 days)."
    hdr = ["Records", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Spam reports", "Coverage"]

    def scell(v, h):
        if v is None:
            return "n/a"
        low = h.get("records_without_event") or h.get("coverage") != "covered"
        return ("≥ " if low else "") + num(v)

    def cells(h):
        low = h.get("coverage") != "covered"
        return [("n/a" if h["records"] is None else ("≥ " if low else "") + num(h["records"])),
                scell(h["processed"], h), scell(h["delivered"], h), scell(h["bounced_or_blocked"], h),
                scell(h["dropped"], h), scell(h["spam_reports"], h), h.get("coverage") or ""]
    gaps = ""
    if ser.get("hours_not_covered"):
        gaps = (f" {ser['hours_not_covered']:,} of the {ser['hours']:,} hours lie in time no export covers"
                + (f" and {ser['hours_partly_covered']:,} partly" if ser.get("hours_partly_covered") else "") + ".")
    elif ser.get("hours_partly_covered"):
        gaps = f" {ser['hours_partly_covered']:,} of the {ser['hours']:,} hours are covered only partly."
    if ser.get("hours_not_covered_with_records"):
        gaps += (f" {ser['hours_not_covered_with_records']:,} hour(s) lie in time no export covers but hold "
                 f"records.")
    if ser["shown"] == "hour":
        w(f"\nPer hour (UTC). {fill}{gaps} The per-minute series is in `minute_series.csv`."
          f"{_partial(avail, 'event')}\n")
        L += _table(["Hour"] + hdr, [[h["hour"]] + cells(h) for h in s["hourly"]] or [["none"] + [""] * 7])
    else:
        shown = s["daily"][:DAILY_SHOWN]
        w(f"\nPer day (UTC): the hourly series has {ser['hours']:,} rows, more than {HOURLY_SHOWN}, so it is in "
          f"`hourly.csv` and days are shown here. {fill}{gaps} Showing {len(shown):,} of {ser['days']:,} days; all "
          f"of them are in `daily.csv`.{_partial(avail, 'event')}\n")
        L += _table(["Day"] + hdr, [[h["day"]] + cells(h) for h in shown] or [["none"] + [""] * 7])
    w("")
    L += _pack_lines(a, top, "timeline")

    w("## 5. Sending sources\n")
    ip_title = "Originating IPs (the client that made the send request)."
    if inv["originating_ips"].get("empty_columns", {}).get("api_keys"):
        ip_title += (" API keys: `empty` means api_key_id is empty in every record of the IP, so the key that sent "
                     "from it is not recorded (not that no key was used).")
    _section(L, ip_title, inv["originating_ips"], top, avail,
             ("originating_ip",), ["IP", "Class", "Processed", "Records", "Messages", "Request keys", "API keys",
                                   "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["ip"], 45), r.get("ip_class", ""), lb(r["processed"], r), num(r["records"]),
                        cnt(r["messages"]), cnt(r["request_keys"]), _api_keys_cell(r), r["first_utc"],
                        r["last_utc"]],
             partial=("event", "message_id"))
    if inv["api_keys"].get("empty"):
        w("API key IDs seen in the rows: none. The api_key_id column exists but is empty in every record, so which "
          "key sent the mail cannot be read from the rows; the export filter recorded for each export (§2, §3) is the "
          "only basis for attributing them to a key.\n")
    else:
        _section(L, "API key IDs seen in the rows.", inv["api_keys"], top, avail, ("api_key_id",),
                 ["api_key_id", "Processed", "Records", "Originating IPs", "First (UTC)", "Last (UTC)"],
                 lambda r: [code(r["api_key_id"], 60), lb(r["processed"], r), num(r["records"]),
                            cnt(r["originating_ips"]), r["first_utc"], r["last_utc"]], partial=("event",))
    rp = s["recipients_per_request"]
    if rp and rp["request_keys"]:
        w(f"Recipients per send request ({num(rp['request_keys'])} request keys with 'processed' events): min "
          f"{num(rp['min'])}, median {num(rp['median'])}, 90th percentile {num(rp['p90'])}, max {num(rp['max'])}.\n")
    _section(L, "SendGrid outbound IPs that carried the mail.", inv["outbound_ips"], top, avail, ("outbound_ip",),
             ["IP", "Type", "Records", "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["ip"], 45), code(r["ip_type"], 20), num(r["records"]), r["first_utc"], r["last_utc"]])
    L += _pack_lines(a, top, "sources")

    w("## 6. Content (attacker-controlled)\n")
    _section(L, "From addresses (normalized: NFKC, lower case, trailing dot and 'mailto:' removed, '%40', '(at)' and "
                "'&#64;' read as '@'; recipient names in the local part and domain masked as described above; "
                "display names are counted, masked the same way, and shown only when an address always uses the "
                "same one).",
             inv["senders"], top, avail,
             ("from_addr",), ["From", "Display name", "Processed", "Records", "Subjects", "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["from_addr"], 80), _sender_names(r), lb(r["processed"], r), num(r["records"]),
                        cnt(r["subjects"]), r["first_utc"], r["last_utc"]], partial=("event",))
    _section(L, "Subjects, masked as described above before counting (one masked form per subject, the same in "
                "every row).", inv["subjects"], top,
             avail, ("subject",), ["Subject", "Processed", "Records", "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["subject"], 100), lb(r["processed"], r), num(r["records"]), r["first_utc"],
                        r["last_utc"]], partial=("event",))
    _section(L, "Domains of clicked links, grouped on their IDNA ASCII form (defanged). The Unicode form is shown "
                "when it differs, so look-alike hosts can be told apart. A host that spells out a recipient's "
                "mailbox name, or the domain of a recipient who clicked it, is shown with `<rcpt-mailbox>` and "
                "`<rcpt-domain>` in their place.", inv["link_domains"], top, avail, ("url",),
             ["Domain (ASCII)", "Unicode form", "Flags", "Clicks", "Recipients", "First (UTC)", "Last (UTC)"],
             lambda r: [defang(r["url_domain"]), defang(r["url_domain_unicode"]) if r["url_domain_unicode"] else "",
                        _domain_flags(r), num(r["clicks"]), cnt(r["recipients"]), r["first_utc"], r["last_utc"]])

    w("## 7. Recipients and outcomes (counts only)\n")
    L += _table(["Event", "Records"], [[code(r["event"], 40), num(r["records"])] for r in s["events"]] or
                [["none", ""]])
    w("")
    _section(L, f"Recipient domains. Recipient values with no readable domain are counted in the row "
                f"`{NO_DOMAIN}`" + (f" ({num(t['recipients_without_domain'])} of them)." if t.get(
                    "recipients_without_domain") else "."), inv["recipient_domains"], top, avail, ("email",),
             ["Domain", "Recipients", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Deferred",
              "Spam reports"],
             lambda r: [code(r["domain"], 40) if r["domain"] == NO_DOMAIN else defang(r["domain"]),
                        num(r["recipients"]), lb(r["processed"], r), lb(r["delivered"], r),
                        lb(r["bounced_or_blocked"], r), lb(r["dropped"], r), lb(r["deferred"], r),
                        lb(r["spam_reports"], r)], partial=("event",))
    _section(L, "Bounce, drop and deferral reasons (masked as subjects are, before counting).",
             inv["reasons"], top, avail, ("reason",), ["Event", "Reason", "Records"],
             lambda r: [code(r["event"], 30), code(r["reason"], 140), num(r["records"])])

    if a.get("targeting"):
        L += targeting_report.render(a["targeting"], top, 8)
        L += targeting_report.render_enrichment(a["targeting"].get("enrichment"), top, 9)
    else:
        w("## 8. Targeting: who was sent to\n")
        w("Not evaluable: the case holds no activity records (activity exports, Email Logs message details or Event "
          "Webhook batches), whose recipients, subjects and senders targeting is built from.\n")
        w("## 9. Model-assisted enrichment (model-generated, unverified)\n")
        w("Not evaluable: enrichment answers questions about the organization domains and campaigns of section 8, "
          "and the case holds no activity records.\n")

    w("## 10. Reconciliation with SendGrid statistics\n")
    rec = a["reconciliation"]
    if rec is None:
        w("No Stats API output was ingested. Pull `GET /v3/stats?start_date=…&end_date=…&aggregated_by=day` (and "
          "per subuser) with a new read-only key, save the JSON unchanged, and intake it with "
          "`--source sendgrid-stats-json` to check the exports against SendGrid's own daily counts.")
    else:
        if rec["rows"]:
            def act_cell(r):
                v = r.get("activity_processed_messages")
                if v is None:
                    return "n/a"
                return ("≥ " if r.get("activity_count_is") == "lower bound" else "") + num(v)

            def delta_cell(r):
                d = r.get("processed_delta")
                if d is None:
                    return ""
                return ("≤ " if r.get("activity_count_is") == "lower bound" else "") + num(d)
            L += _table(["Day", "Scope", "Stats processed", "Stats requests", "Exports: processed messages", "Delta",
                         "Comparison"],
                        [[r["day"], code(r["scope"], 40), num(r["stats_processed"]), num(r["stats_requests"]),
                          act_cell(r), delta_cell(r), r.get("comparison", "")] for r in rec["rows"]])
            w("")
        if rec["conflicts"]:
            w("Values that differ between statistics pulls (the highest is used above):\n")
            L += _table(["Day", "Scope", "Metric", "Values (evidence id)"],
                        [[c["day"], code(c["scope"], 40), code(c["metric"], 30),
                          ", ".join(f"{num(v['value'])} ({v['evidence_id']})" for v in c["values"])]
                         for c in rec["conflicts"]])
            w("")
        L += [f"- {n}" for n in rec["notes"]]
    w("")
    L += _pack_lines(a, top, "reconciliation")

    w("## 11. Account configuration\n")
    if not a.get("config"):
        L += ["No account configuration snapshot is in the case. The SendGrid triage guide lists the read-only "
              "requests that take one.", ""]
    L += _pack_lines(a, top, "section")

    w("## 12. What the evidence cannot show\n")
    L += [f"- {x}" for x in a["cannot_see"]]
    w("")

    w("## 13. Method\n")
    L += [
        "- Each export was hashed (SHA-256) before parsing; `valkyrie-ir verify` re-hashes it, checks each stored "
        "activity record's hash and record_id, derives every stored column again from the record as stored at "
        "intake, and checks the audit chain.",
        "- Every record keeps its parsed record number (1-based, file order, counting parsed records only), a "
        "record_id (SHA-256 of the file hash and that number) and a hash of the record as stored at intake (a CSV "
        "row as a JSON object of its cells, a JSON record in canonical JSON); `valkyrie-ir show CASE RECORD_ID` "
        "prints the stored record. Rejected records are listed by line number, or by record number for a JSON "
        "array (§3 says for each export which, and for a CSV whether that is the physical line or the CSV reader's "
        "count) and kept in table `sg_reject`.",
        f"- Duplicates across exports: {clean(a['cross_file']['dedup']['note'], 1500)}; they are counted once. "
        "Identical records inside one export are all kept. The copy kept for citation is the one with the finest "
        "timestamp, then the most filled fields, then the export with the lowest SHA-256, so the analysis does not "
        "depend on the order the exports were intaken in. Copies that may be the same event but cannot be matched "
        "safely are counted in §1 and §3 with how many records too many they can make.",
        "- Timestamps: 10-digit UNIX seconds, 13-digit milliseconds, 14-digit yyyymmddHHMMSS and text with Z, an "
        "offset or UTC/GMT are read as given; text without a zone is read in the time zone given at intake (default "
        "UTC) and flagged; anything else stays unparsed. Times before 2009 or two days or more after the file's "
        "intake are treated as implausible: they are listed in §3 and excluded from spans, edges, gap checks and "
        "series.",
        "- Coverage edges are judged on 'processed' (send) events when the export has them, because later events of "
        "the same messages can trail the sends by hours. Exports without an event column or without send events "
        "cannot show missing sends, so the time they cover is reported as not evaluable, not as a gap.",
        f"- The hourly and minute series are filled over a span of at most 400 days: the requested windows together "
        f"with the first and last usable timestamps, else the requested windows alone, else the first and last "
        f"usable timestamps, else the stretch of at most 400 days holding the most records. Outside that span only "
        f"periods with records are listed. The Markdown shows up to {HOURLY_SHOWN} hours, otherwise days.",
        "- Coverage of a period: an export below the cap covers its requested window; one at or near the cap whose "
        "missing part is the end covers its window up to its last record, that instant excluded (the cap can cut "
        "records off there), and one whose missing part is the start covers it from just after its first record; any "
        "other export at or near the cap, and an export without a recorded window, covers the span of its sends. "
        "Records an export holds outside the part it covers never make that time covered: a period that holds only "
        "such records reads 'not covered, has records', and a day with sends outside covered time is a lower bound "
        "in the comparison with SendGrid's statistics. A period no export covers shows n/a, never 0; the counts of a "
        "period covered only in part, or covered by a capped export whose missing records cannot be placed, are "
        "lower bounds.",
        "- Link hosts are converted with Python's IDNA 2003 codec: full-width letters and dots fold to ASCII, so "
        "spellings of one host are counted together, and non-ASCII hosts are shown in their xn-- form with the "
        "Unicode form and a flag when one label mixes scripts.",
        "- A field is *n/a* or 'not in this export' when the export has no such column, and *empty* when the column "
        "exists but holds nothing. Neither is evidence that something did not happen.",
    ]
    L += _pack_lines(a, top, "method")
    L += [
        f"- Audit chain head when this report was generated: entry {audit_head[0]}, hash `{audit_head[1]}`. Check a "
        f"shared copy with `valkyrie-ir verify CASE --expect-head {audit_head[1]}` (the report's own entry follows "
        f"it).",
    ]
    return "\n".join(L) + "\n"
