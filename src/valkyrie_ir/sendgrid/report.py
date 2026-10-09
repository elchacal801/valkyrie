"""Render the SendGrid analysis as Markdown, JSON and CSV.

Report rules:
- No recipient addresses. Recipients appear only as counts and domains, and e-mail addresses found inside
  subjects and bounce reasons are replaced with ``<email>``.
- Attacker-controllable strings (subjects, senders, reasons, links) are shown inside code spans, stripped of control
  and bidirectional characters, pipe-escaped and length-limited; link domains are defanged.
- Every list shows "N of M"; the complete lists are in the CSV files next to the report.
- CSV cells that a spreadsheet would treat as a formula are prefixed with an apostrophe.
"""

import csv
import json
import re
from pathlib import Path

from valkyrie_ir import __version__
from valkyrie_ir.case import Case

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_CTRL = re.compile(r"[\x00-\x1f\x7f​-‏  ‪-‮⁦-⁩﻿]")
_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def redact_emails(s):
    return _EMAIL.sub("<email>", s) if isinstance(s, str) else s


def clean(s, limit: int = 120) -> str:
    if s is None:
        return ""
    s = _CTRL.sub(" ", str(s))
    if len(s) > limit:
        s = s[:limit] + " …[truncated]"
    return s


def code(s, limit: int = 120) -> str:
    s = clean(s, limit).replace("`", "'").replace("|", "\\|")
    return f"`{s}`" if s else "*(empty)*"


def defang(s: str) -> str:
    return clean(s, 200).replace(".", "[.]") if s else ""


def num(n) -> str:
    return "" if n is None else f"{n:,}" if isinstance(n, int) else str(n)


def _table(headers: list[str], rows: list[list]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return out


def _shown(items: list, top: int) -> tuple[list, str]:
    return items[:top], (f"Showing {min(top, len(items)):,} of {len(items):,}." if items else "None in the evidence.")


def _safe_cell(v):
    if isinstance(v, (list, dict)):
        v = json.dumps(v, ensure_ascii=False, default=str)
    if isinstance(v, str) and v.startswith(_FORMULA):
        return "'" + v
    return v


def write_csv(case: Case, path: Path, rows: list[dict]) -> Path:
    path = case.guard_output(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols or ["(no rows)"])
        for r in rows:
            w.writerow([_safe_cell(r.get(c)) for c in cols])
    return path


def _redacted(a: dict) -> dict:
    """Apply e-mail redaction to free-text fields everywhere they are written out."""
    s = a["summary"]
    for r in s["subjects"]:
        r["subject"] = redact_emails(r["subject"])
    for r in s["reasons"]:
        r["reason"] = redact_emails(r["reason"])
    return a


def write_outputs(case: Case, a: dict, stamp: str) -> list[Path]:
    a = _redacted(a)
    s = a["summary"]
    res = case.results_dir / f"sendgrid-{stamp}"
    outs = []
    # wide per-minute series: one row per minute, one column per event type
    events = sorted({r["event"] for r in s["minute_series"]})
    wide: dict = {}
    for r in s["minute_series"]:
        row = wide.setdefault(r["minute"], {"minute_utc": r["minute"].strftime("%Y-%m-%dT%H:%M:00Z"), "total": 0,
                                            **{e: 0 for e in events}})
        row[r["event"]] = r["records"]
        row["total"] += r["records"]
    outs.append(write_csv(case, res / "minute_series.csv", list(wide.values())))
    for name in ("originating_ips", "api_keys", "senders", "subjects", "link_domains", "recipient_domains",
                 "reasons", "outbound_ips", "hourly", "events"):
        outs.append(write_csv(case, res / f"{name}.csv", s[name]))
    gaps = [{"evidence_id": c["evidence_id"], **g} for c in a["coverage"] for g in c["empty_minute_ranges"]]
    outs.append(write_csv(case, res / "empty_minute_ranges.csv", gaps))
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

    js = dict(a)
    js["summary"] = {k: v for k, v in s.items() if k != "minute_series"}
    js["tool_version"] = __version__
    js["generated_utc"] = stamp
    jpath = case.guard_output(case.reports_dir / f"sendgrid-triage-{stamp}.json")
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump(js, f, indent=2, ensure_ascii=False, default=str)
        f.write("\n")
    outs.append(jpath)
    mpath = case.guard_output(case.reports_dir / f"sendgrid-triage-{stamp}.md")
    with open(mpath, "w", encoding="utf-8") as f:
        f.write(render_markdown(case, a, stamp, res))
    outs.append(mpath)
    return outs


def render_markdown(case: Case, a: dict, stamp: str, res: Path) -> str:
    s, top = a["summary"], a["summary"]["top"]
    t = s["totals"]
    L: list[str] = []
    w = L.append
    w(f"# SendGrid triage report: case {code(a['case_id'], 64)}\n")
    w(f"Generated {stamp} by valkyrie-ir {__version__}. Deterministic output from the hashed exports listed in "
      f"§2; no language model was involved. This report contains no recipient addresses. Full tables: "
      f"`{res.relative_to(case.root)}/`.\n")
    w("Strings marked as code (`like this`) come from the evidence and may be attacker-controlled. They are shown "
      "escaped and shortened, and link domains are defanged.\n")

    w("## 1. Read this first\n")
    warn = []
    for c in a["coverage"]:
        for f in c["findings"]:
            warn.append(f"Evidence {c['evidence_id']}: {f}")
    cf = a["cross_file"]
    removed = sum(d["records"] for d in cf["exact_duplicates_removed"])
    if removed:
        warn.append(f"{removed:,} record(s) appear in more than one export (overlapping slices) and are counted once.")
    if cf["same_event_in_several_files_after_dedup"]:
        warn.append(f"{cf['same_event_in_several_files_after_dedup']:,} record(s) describe the same message, event, "
                    f"time and recipient in exports with different column layouts; they are not merged, so counts "
                    f"may include both copies.")
    if not warn:
        warn.append("No coverage problems were detected. That is not proof of completeness: see §9.")
    L += [f"- {x}" for x in warn]
    w("")

    w("## 2. Evidence\n")
    rows = []
    for e in a["evidence"]:
        window = (f"{e.get('requested_start') or '?'} to {e.get('requested_end') or '?'}"
                  if e.get("requested_start") or e.get("requested_end") else "not recorded")
        rows.append([e["evidence_id"], code(Path(e["path"]).name, 60), f"`{e['sha256']}`", num(e.get("size_bytes")),
                     e.get("source_type", ""), e.get("role", ""), num(e.get("records_parsed")),
                     num(e.get("records_rejected")), window, code(e.get("filter"), 80) if e.get("filter") else "",
                     e.get("custody", "")])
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
        L += [
            f"- Records: {num(c['records_parsed'])} parsed, {num(c['records_rejected'])} rejected "
            f"({num(c['records_total'])} in total; export cap {'reached' if c['cap'] == 'equal' else 'nearly reached' if c['cap'] else 'not reached'}).",
            f"- Time span: {c['first_utc'] or 'none'} to {c['last_utc'] or 'none'} (UTC); "
            f"{c['sort_order']}; precision {', '.join(c['ts_precisions']) or 'unknown'}.",
            f"- Requested window: {e.get('requested_start_utc') or 'not recorded'} to "
            f"{e.get('requested_end_utc') or 'not recorded'}; missing part: **{e.get('missing')}**.",
            f"- Export filter (the only basis for attributing these rows to a key when api_key_id is empty): "
            f"{code(c['filter'], 200) if c['filter'] else 'not recorded'}.",
            f"- Canonical fields not in this export: {', '.join(c['fields_not_in_export']) or 'none'}.",
        ]
        gaps = c["empty_minute_ranges"]
        shown, note = _shown(gaps, top)
        if gaps:
            w(f"\nMinutes with no records inside the span. {note}\n")
            L += _table(["From (UTC)", "To (UTC)", "Minutes"], [[g["from_utc"], g["to_utc"], g["minutes"]] for g in shown])
        w("\nField population by event type (populated / empty; `n/a` = column not in this export):\n")
        fields = ["api_key_id", "credential_id", "originating_ip", "outbound_ip", "message_id", "recv_message_id"]
        prow = []
        for f in c["field_population"]:
            cells = []
            for fld in fields:
                st = f["fields"][fld]
                cells.append("n/a" if st["state"] == "not_in_export" else f"{st['populated']:,} / {st['empty']:,}")
            prow.append([code(f["event"], 40), num(f["records"])] + cells)
        L += _table(["Event", "Records"] + fields, prow)
        w("")

    w("## 4. Timeline\n")
    L += [
        f"- Records analysed (after removing cross-export duplicates): {num(t['records'])}; without a usable "
        f"timestamp: {num(t['records_without_time'])}.",
        f"- Span: {t['first_utc'] or 'none'} to {t['last_utc'] or 'none'} (UTC).",
        f"- Messages: {num(t['messages'])} distinct message IDs, {num(t['messages_processed'])} with a 'processed' "
        f"event.",
        f"- Send requests: {num(t['request_keys'])} distinct request keys, based on {t['request_key_basis']}.",
        f"- Recipients: {num(t['recipients'])} distinct addresses ({num(t['recipients_processed'])} on 'processed' "
        f"events). Addresses are not listed in this report.",
    ]
    for label, title in (("first_processed", "First"), ("last_processed", "Last")):
        r = s["citations"].get(label)
        if r:
            w(f"- {title} 'processed' event: {r['ts_utc']} from {code(r['originating_ip'] or '(no IP)', 60)}; "
              f"evidence {r['evidence_id']}, record {num(r['ordinal'])}, record_id `{r['record_id'][:16]}…`.")
    if s["peak_processed_minute"]:
        p = s["peak_processed_minute"]
        w(f"- Busiest minute: {p['minute']} with {num(p['processed'])} 'processed' events.")
    w("\nPer hour (UTC):\n")
    L += _table(["Hour", "Records", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Spam reports"],
                [[h["hour"], num(h["records"]), num(h["processed"]), num(h["delivered"]), num(h["bounced_or_blocked"]),
                  num(h["dropped"]), num(h["spam_reports"])] for h in s["hourly"]] or [["none", "", "", "", "", "", ""]])
    w("")

    w("## 5. Sending sources\n")
    shown, note = _shown(s["originating_ips"], top)
    w(f"Originating IPs (the client that made the send request). {note}\n")
    if shown:
        L += _table(["IP", "Class", "Processed", "Records", "Messages", "Request keys", "API keys", "First (UTC)",
                     "Last (UTC)"],
                    [[code(r["ip"], 45), r["ip_class"], num(r["processed"]), num(r["records"]), num(r["messages"]),
                      num(r["request_keys"]), num(r["api_keys"]), r["first_utc"], r["last_utc"]] for r in shown])
    shown, note = _shown(s["api_keys"], top)
    w(f"\nAPI key IDs seen in the rows. {note}\n")
    if shown:
        L += _table(["api_key_id", "Processed", "Records", "Originating IPs", "First (UTC)", "Last (UTC)"],
                    [[code(r["api_key_id"], 60), num(r["processed"]), num(r["records"]), num(r["originating_ips"]),
                      r["first_utc"], r["last_utc"]] for r in shown])
    rp = s["recipients_per_request"]
    if rp and rp["request_keys"]:
        w(f"\nRecipients per send request ({num(rp['request_keys'])} request keys with 'processed' events): "
          f"min {num(rp['min'])}, median {num(rp['median'])}, 90th percentile {num(rp['p90'])}, max {num(rp['max'])}.")
    shown, note = _shown(s["outbound_ips"], top)
    w(f"\nSendGrid outbound IPs that carried the mail. {note}\n")
    if shown:
        L += _table(["IP", "Type", "Records", "First (UTC)", "Last (UTC)"],
                    [[code(r["ip"], 45), code(r["ip_type"], 20), num(r["records"]), r["first_utc"], r["last_utc"]]
                     for r in shown])
    w("")

    w("## 6. Content (attacker-controlled)\n")
    shown, note = _shown(s["senders"], top)
    w(f"From addresses. {note}\n")
    if shown:
        L += _table(["From", "Processed", "Records", "Subjects", "First (UTC)", "Last (UTC)"],
                    [[code(r["from_addr"], 80), num(r["processed"]), num(r["records"]), num(r["subjects"]),
                      r["first_utc"], r["last_utc"]] for r in shown])
    shown, note = _shown(s["subjects"], top)
    w(f"\nSubjects (e-mail addresses inside them are redacted). {note}\n")
    if shown:
        L += _table(["Subject", "Processed", "Records", "First (UTC)", "Last (UTC)"],
                    [[code(r["subject"], 100), num(r["processed"]), num(r["records"]), r["first_utc"], r["last_utc"]]
                     for r in shown])
    shown, note = _shown(s["link_domains"], top)
    w(f"\nDomains of clicked links (defanged). {note}\n")
    if shown:
        L += _table(["Domain", "Clicks", "Recipients", "First (UTC)", "Last (UTC)"],
                    [[defang(r["url_domain"]), num(r["clicks"]), num(r["recipients"]), r["first_utc"], r["last_utc"]]
                     for r in shown])
    w("")

    w("## 7. Recipients and outcomes (counts only)\n")
    L += _table(["Event", "Records"], [[code(r["event"], 40), num(r["records"])] for r in s["events"]] or
                [["none", ""]])
    shown, note = _shown(s["recipient_domains"], top)
    w(f"\nRecipient domains. {note}\n")
    if shown:
        L += _table(["Domain", "Recipients", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Deferred",
                     "Spam reports"],
                    [[defang(r["domain"]), num(r["recipients"]), num(r["processed"]), num(r["delivered"]),
                      num(r["bounced_or_blocked"]), num(r["dropped"]), num(r["deferred"]), num(r["spam_reports"])]
                     for r in shown])
    shown, note = _shown(s["reasons"], top)
    w(f"\nBounce, drop and deferral reasons (e-mail addresses redacted). {note}\n")
    if shown:
        L += _table(["Event", "Reason", "Records"],
                    [[code(r["event"], 30), code(r["reason"], 140), num(r["records"])] for r in shown])
    w("")

    w("## 8. Reconciliation with SendGrid statistics\n")
    rec = a["reconciliation"]
    if not rec:
        w("No Stats API output was ingested. Pull `GET /v3/stats?start_date=…&end_date=…&aggregated_by=day` (and "
          "per subuser) with a read-only key, save the JSON unchanged, and intake it with "
          "`--source sendgrid-stats-json` to check the exports against SendGrid's own daily counts.")
    else:
        L += _table(["Day", "Scope", "Stats processed", "Stats requests", "Export: processed messages",
                     "Delta", "Export coverage of the day"],
                    [[r["day"], code(r["scope"], 40), num(r["stats_processed"]), num(r["stats_requests"]),
                      num(r["activity_processed_messages"]), num(r.get("processed_delta")),
                      r["activity_day_coverage"]] for r in rec["rows"]])
        w("")
        L += [f"- {n}" for n in rec["notes"]]
    w("")

    w("## 9. What we cannot see\n")
    L += [f"- {x}" for x in a["cannot_see"]]
    w("")

    w("## 10. Method\n")
    L += [
        "- Each export was hashed (SHA-256) before parsing; `valkyrie-ir verify` re-hashes it and checks the audit "
        "chain.",
        "- Every record keeps its ordinal (1-based, in file order among parsed records), a record_id "
        "(SHA-256 of the file hash and ordinal) and a hash of its verbatim field values. Unparseable records are "
        "kept in table `sg_reject` with their record numbers (header = 1).",
        "- Records identical in every field that appear in more than one export are counted once; identical "
        "records inside one export are all kept.",
        "- Numeric timestamps are read as UNIX seconds (9-11 digits) or milliseconds (12-14 digits); text "
        "timestamps without an offset are read in the time zone given at intake (default UTC) and flagged.",
        "- A field is *n/a* when the export has no such column and *empty* when the column exists but holds "
        "nothing. Neither is evidence that something did not happen.",
        "- Counts in this report are of exported records. They are only as complete as the exports, which §1 and §3 "
        "assess.",
    ]
    return "\n".join(L) + "\n"
