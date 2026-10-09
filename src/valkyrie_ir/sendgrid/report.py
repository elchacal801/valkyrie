"""Render the SendGrid analysis as Markdown, JSON and CSV.

Report rules:
- The recipient column is never listed: recipients appear only as counts and domains. Tokens containing '@' inside
  subjects and bounce reasons are replaced with ``<email>`` before grouping, and From values equal to a recipient
  address are withheld.
- Attacker-controllable strings (subjects, senders, reasons, links, domains) are shown inside code spans, stripped
  of control and format characters, pipe-escaped and length-limited; link and recipient domains are defanged.
- Every list shows "N of M"; the complete lists are in the CSV files next to the report, written straight from the
  store in batches.
- CSV cells (including the header row) that a spreadsheet could treat as a formula are neutralised.
"""

import csv
import json
import re
import unicodedata
from pathlib import Path

from valkyrie_ir import __version__
from valkyrie_ir.case import Case

_FORMULA = ("=", "+", "-", "@", "\t", "\r")
_SEGMENT_TRIGGER = re.compile(r"([;,])(\s*)([=+\-@])")
BATCH = 50_000


def clean(s, limit: int = 120) -> str:
    """Replace control and format characters (Unicode Cc/Cf, which include bidi overrides) and cap the length."""
    if s is None:
        return ""
    s = "".join(" " if unicodedata.category(ch) in ("Cc", "Cf") else ch for ch in str(s))
    if len(s) > limit:
        s = s[:limit] + " …[truncated]"
    return s


def code(s, limit: int = 120) -> str:
    s = clean(s, limit).replace("`", "'").replace("|", "\\|")
    return f"`{s}`" if s.strip() else "*(empty)*"


def defang(s) -> str:
    return code(str(s).replace(".", "[.]"), 200) if s else "*(empty)*"


def num(n) -> str:
    return "" if n is None else f"{n:,}" if isinstance(n, int) else str(n)


def _table(headers: list[str], rows: list[list]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return out


def _safe_cell(v):
    if isinstance(v, (list, dict)):
        v = json.dumps(v, ensure_ascii=True, default=str)
    if isinstance(v, str):
        v = "".join(" " if unicodedata.category(ch) in ("Cc", "Cf") and ch not in "\t" else ch for ch in v)
        v = _SEGMENT_TRIGGER.sub(lambda m: f"{m.group(1)}{m.group(2)}'{m.group(3)}", v)
        if v.startswith(_FORMULA):
            v = "'" + v
    return v


def write_csv_rows(case: Case, path: Path, columns: list[str], batches) -> Path:
    path = case.guard_output(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([_safe_cell(c) for c in (columns or ["(no rows)"])])
        for batch in batches:
            for r in batch:
                w.writerow([_safe_cell(v) for v in r])
    return path


def write_csv(case: Case, path: Path, rows: list[dict]) -> Path:
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return write_csv_rows(case, path, cols, [[[r.get(c) for c in cols] for r in rows]])


def write_query(case: Case, con, path: Path, sql: str) -> Path:
    cur = con.execute(sql)
    cols = [d[0] for d in cur.description]

    def batches():
        while True:
            chunk = cur.fetchmany(BATCH)
            if not chunk:
                return
            yield chunk
    return write_csv_rows(case, path, cols, batches())


def _strip_for_json(a: dict) -> dict:
    """The JSON report: inventories capped at top N with totals, evidence entries without raw header cells."""
    from valkyrie_ir.sendgrid import targeting_report
    js = dict(a)
    js["evidence"] = [{k: v for k, v in e.items() if k not in ("header", "column_notes")} for e in a["evidence"]]
    s = dict(a["summary"])
    s.pop("minute_sql", None)
    s["inventories"] = {k: {"total": v["total"], "top": v["rows"]} for k, v in s["inventories"].items()}
    js["summary"] = s
    if a.get("targeting"):
        js["targeting"] = targeting_report.strip_for_json(a["targeting"])
    return js


def write_outputs(case: Case, con, a: dict, stamp: str, audit_head: tuple[int, str]) -> list[Path]:
    from valkyrie_ir.sendgrid import targeting_report
    s = a["summary"]
    res = case.results_dir / f"sendgrid-{stamp}"
    outs = [write_query(case, con, res / "minute_series.csv", s["minute_sql"])]
    for name, inv in s["inventories"].items():
        outs.append(write_query(case, con, res / f"{name}.csv", inv["sql"]))
    outs.append(write_csv(case, res / "hourly.csv", s["hourly"]))
    outs.append(write_csv(case, res / "events.csv", s["events"]))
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

    js = _strip_for_json(a)
    js["tool_version"] = __version__
    js["generated_utc"] = stamp
    js["audit_head_before_report"] = {"seq": audit_head[0], "hash": audit_head[1]}
    jpath = case.guard_output(case.reports_dir / f"sendgrid-triage-{stamp}.json")
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump(js, f, indent=2, ensure_ascii=True, default=str)
        f.write("\n")
    outs.append(jpath)
    mpath = case.guard_output(case.reports_dir / f"sendgrid-triage-{stamp}.md")
    with open(mpath, "w", encoding="utf-8") as f:
        f.write(render_markdown(case, a, stamp, res, audit_head))
    outs.append(mpath)
    return outs


def _absent(avail: dict, *fields) -> str | None:
    """'not in this export' text when every export lacks one of the fields."""
    missing = [f for f in fields if avail[f]["state"] == "none"]
    return f"Not in this export (no {', '.join(missing)} column)." if missing else None


def _partial(avail: dict, *fields) -> str:
    notes = [f"{f} is missing from evidence {', '.join(map(str, avail[f]['missing_in']))}"
             for f in fields if avail[f]["state"] == "some"]
    return f" Note: {'; '.join(notes)}." if notes else ""


def _section(L, title: str, inv: dict, top: int, avail: dict, fields: tuple, headers: list, row_fn) -> None:
    absent = _absent(avail, *fields)
    if absent:
        L.append(f"{title} {absent}\n")
        return
    rows = inv["rows"][:top]
    note = (f"Showing {len(rows):,} of {inv['total']:,}." if inv["total"] else "None in the evidence.")
    L.append(f"{title} {note}{_partial(avail, *fields)}\n")
    if rows:
        L.extend(_table(headers, [row_fn(r) for r in rows]))
        L.append("")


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
      + f", and re-running on the same case gives the same tables. Recipient addresses are not listed: "
      f"recipients appear as counts and domains, addresses inside subjects and bounce reasons are replaced with "
      f"`<email>`, and From values equal to a recipient address are withheld. Full tables: "
      f"`{res.relative_to(case.root)}/`.\n")
    w("Strings shown as code (`like this`) come from the evidence and may be attacker-controlled. They are shown "
      "escaped and shortened, and domains are defanged.\n")

    w("## 1. Read this first\n")
    L += [f"- {x}" for x in a["headline"]] or ["- No coverage problems were detected. That is not proof of "
                                               "completeness: see §11."]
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
        cap = {"equal": "reached", "near": "nearly reached"}.get(c["cap"], "not reached")
        L += [
            f"- Records: {num(c['records_parsed'])} parsed, {num(c['records_rejected'])} rejected "
            f"({num(c['records_total'])} in total; export cap {cap}).",
            f"- Span of {c['span_basis']}: {c['first_utc'] or 'none'} to {c['last_utc'] or 'none'} (UTC). All events: "
            f"{c['all_events_first_utc'] or 'none'} to {c['all_events_last_utc'] or 'none'}"
            + (f"; {num(e['non_send_events_after_last_send'])} non-send event(s) after the last send"
               if e.get("non_send_events_after_last_send") else "") + ".",
            f"- Order: {c['sort_order']}; timestamp precision {', '.join(c['ts_precisions']) or 'unknown'}.",
            f"- Requested window: {e.get('requested_start_utc') or 'not recorded'} to "
            f"{e.get('requested_end_utc') or 'not recorded'}; missing part: **{e.get('missing')}**.",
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
        if c["rejected_lines"]:
            shown = c["rejected_lines"][:top]
            w(f"\nRejected records (CSV line as the parser counts it: header = 1). Showing {len(shown):,} of "
              f"{len(c['rejected_lines']):,}.\n")
            L += _table(["CSV line", "Errors"], [[num(r["csv_line"]), ", ".join(r["errors"])] for r in shown])
        w("\nField population by event type (populated / empty; `n/a` = column not in this export):\n")
        fields = ["api_key_id", "credential_id", "originating_ip", "outbound_ip", "message_id", "recv_message_id"]
        prow = []
        for f in c["field_population"]:
            cells = []
            for fld in fields:
                st = f["fields"][fld]
                cells.append("n/a" if st["state"] == "not_in_export" else f"{st['populated']:,} / {st['empty']:,}")
            prow.append([code(f["event"], 40), num(f["records"])] + cells)
        L += _table(["Event", "Records"] + fields, prow or [["none", "0"] + [""] * len(fields)])
        w("")
    cf = a["cross_file"]
    if cf["combined_empty_minute_ranges"] or cf["unrequested_ranges"]:
        w("### All exports together\n")
        span = cf["combined_span"]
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

    w("## 4. Timeline\n")
    no_event = _absent(avail, "event")
    L += [
        f"- Records analysed (after removing cross-export duplicates): {num(t['records'])}; without a usable "
        f"timestamp: {num(t['records_without_time'])}.",
        f"- Span of all events: {t['first_utc'] or 'none'} to {t['last_utc'] or 'none'} (UTC).",
        f"- Messages: " + (_absent(avail, "message_id") or
                           f"{num(t['messages'])} distinct message IDs, " +
                           (no_event or f"{num(t['messages_processed'])} with a 'processed' event.")),
        f"- Send requests: " + (_absent(avail, "message_id", "recv_message_id")
                                if avail["message_id"]["state"] == "none" and avail["recv_message_id"]["state"] == "none"
                                else f"{num(t['request_keys'])} distinct request keys, based on {t['request_key_basis']}."),
        f"- Recipients: " + (_absent(avail, "email") or
                             f"{num(t['recipients'])} distinct addresses (" +
                             (no_event or f"{num(t['recipients_processed'])} on 'processed' events") +
                             "). Addresses are not listed."),
    ]
    if no_event:
        w(f"- 'Processed' (send) results: {no_event} Every send-based figure below is not evaluable.")
    for label, title in (("first_processed", "First"), ("last_processed", "Last")):
        r = s["citations"].get(label)
        if r:
            w(f"- {title} 'processed' event: {r['ts_utc']} from {code(r['originating_ip'] or '(no IP)', 60)}; evidence "
              f"{r['evidence_id']}, parsed record #{num(r['ordinal'])}, timestamp as exported {code(r['ts_raw'], 40)}, "
              f"message ID {code(r['message_id'], 80)}, record_id `{r['record_id'][:16]}…` (`valkyrie-ir show`).")
    if s["peak_processed_minute"]:
        p = s["peak_processed_minute"]
        w(f"- Busiest minute: {p['minute']} with {num(p['processed'])} 'processed' events.")
    w("\nPer hour (UTC; hours without records show zeros):\n")
    L += _table(["Hour", "Records", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Spam reports"],
                [[h["hour"], num(h["records"]), num(h["processed"]), num(h["delivered"]), num(h["bounced_or_blocked"]),
                  num(h["dropped"]), num(h["spam_reports"])] for h in s["hourly"]] or [["none", "", "", "", "", "", ""]])
    w("")

    w("## 5. Sending sources\n")
    _section(L, "Originating IPs (the client that made the send request).", inv["originating_ips"], top, avail,
             ("originating_ip",), ["IP", "Class", "Processed", "Records", "Messages", "Request keys", "API keys",
                                   "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["ip"], 45), r.get("ip_class", ""), num(r["processed"]), num(r["records"]),
                        num(r["messages"]), num(r["request_keys"]), num(r["api_keys"]), r["first_utc"], r["last_utc"]])
    _section(L, "API key IDs seen in the rows.", inv["api_keys"], top, avail, ("api_key_id",),
             ["api_key_id", "Processed", "Records", "Originating IPs", "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["api_key_id"], 60), num(r["processed"]), num(r["records"]), num(r["originating_ips"]),
                        r["first_utc"], r["last_utc"]])
    rp = s["recipients_per_request"]
    if rp and rp["request_keys"]:
        w(f"Recipients per send request ({num(rp['request_keys'])} request keys with 'processed' events): min "
          f"{num(rp['min'])}, median {num(rp['median'])}, 90th percentile {num(rp['p90'])}, max {num(rp['max'])}.\n")
    _section(L, "SendGrid outbound IPs that carried the mail.", inv["outbound_ips"], top, avail, ("outbound_ip",),
             ["IP", "Type", "Records", "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["ip"], 45), code(r["ip_type"], 20), num(r["records"]), r["first_utc"], r["last_utc"]])

    w("## 6. Content (attacker-controlled)\n")
    _section(L, "From addresses.", inv["senders"], top, avail, ("from_addr",),
             ["From", "Processed", "Records", "Subjects", "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["from_addr"], 80), num(r["processed"]), num(r["records"]), num(r["subjects"]),
                        r["first_utc"], r["last_utc"]])
    _section(L, "Subjects (tokens containing '@' are replaced with `<email>` before counting).", inv["subjects"], top,
             avail, ("subject",), ["Subject", "Processed", "Records", "First (UTC)", "Last (UTC)"],
             lambda r: [code(r["subject"], 100), num(r["processed"]), num(r["records"]), r["first_utc"],
                        r["last_utc"]])
    _section(L, "Domains of clicked links (defanged).", inv["link_domains"], top, avail, ("url",),
             ["Domain", "Clicks", "Recipients", "First (UTC)", "Last (UTC)"],
             lambda r: [defang(r["url_domain"]), num(r["clicks"]), num(r["recipients"]), r["first_utc"],
                        r["last_utc"]])

    w("## 7. Recipients and outcomes (counts only)\n")
    L += _table(["Event", "Records"], [[code(r["event"], 40), num(r["records"])] for r in s["events"]] or
                [["none", ""]])
    w("")
    _section(L, "Recipient domains.", inv["recipient_domains"], top, avail, ("email",),
             ["Domain", "Recipients", "Processed", "Delivered", "Bounced/blocked", "Dropped", "Deferred",
              "Spam reports"],
             lambda r: [defang(r["domain"]), num(r["recipients"]), num(r["processed"]), num(r["delivered"]),
                        num(r["bounced_or_blocked"]), num(r["dropped"]), num(r["deferred"]), num(r["spam_reports"])])
    _section(L, "Bounce, drop and deferral reasons (tokens containing '@' replaced before counting).",
             inv["reasons"], top, avail, ("reason",), ["Event", "Reason", "Records"],
             lambda r: [code(r["event"], 30), code(r["reason"], 140), num(r["records"])])

    if a.get("targeting"):
        L += targeting_report.render(a["targeting"], top, 8)
        L += targeting_report.render_enrichment(a["targeting"].get("enrichment"), top, 9)

    w("## 10. Reconciliation with SendGrid statistics\n")
    rec = a["reconciliation"]
    if rec is None:
        w("No Stats API output was ingested. Pull `GET /v3/stats?start_date=…&end_date=…&aggregated_by=day` (and "
          "per subuser) with a new read-only key, save the JSON unchanged, and intake it with "
          "`--source sendgrid-stats-json` to check the exports against SendGrid's own daily counts.")
    else:
        if rec["rows"]:
            L += _table(["Day", "Scope", "Stats processed", "Stats requests", "Exports: processed messages", "Delta",
                         "Comparison"],
                        [[r["day"], code(r["scope"], 40), num(r["stats_processed"]), num(r["stats_requests"]),
                          num(r.get("activity_processed_messages")) if r.get("activity_processed_messages") is not None
                          else "n/a", num(r.get("processed_delta")), r.get("comparison", "")] for r in rec["rows"]])
            w("")
        if rec["conflicts"]:
            w("Values that differ between statistics files (the highest is used above):\n")
            L += _table(["Day", "Scope", "Metric", "Values (evidence id)"],
                        [[c["day"], code(c["scope"], 40), code(c["metric"], 30),
                          ", ".join(f"{num(v['value'])} ({v['evidence_id']})" for v in c["values"])]
                         for c in rec["conflicts"]])
            w("")
        L += [f"- {n}" for n in rec["notes"]]
    w("")

    w("## 11. What we cannot see\n")
    L += [f"- {x}" for x in a["cannot_see"]]
    w("")

    w("## 12. Method\n")
    L += [
        "- Each export was hashed (SHA-256) before parsing; `valkyrie-ir verify` re-hashes it, re-derives the stored "
        "rows from their verbatim values and checks the audit chain.",
        "- Every record keeps its parsed record number (1-based, file order, counting parsed records only), a "
        "record_id (SHA-256 of the file hash and that number) and a hash of its verbatim field values; "
        "`valkyrie-ir show CASE RECORD_ID` prints the verbatim record. Rejected records are listed by CSV line "
        "(header = 1) and kept in table `sg_reject`.",
        "- Records identical in every field that appear in more than one export are counted once; identical "
        "records inside one export are all kept.",
        "- Timestamps: 10-digit UNIX seconds, 13-digit milliseconds, 14-digit yyyymmddHHMMSS and text with Z, an "
        "offset or UTC/GMT are read as given; text without a zone is read in the time zone given at intake (default "
        "UTC) and flagged; anything else stays unparsed.",
        "- Coverage edges are judged on 'processed' (send) events when the export has them, because later events of "
        "the same messages can trail the sends by hours.",
        "- A field is *n/a* or 'not in this export' when the export has no such column, and *empty* when the column "
        "exists but holds nothing. Neither is evidence that something did not happen.",
        f"- Audit chain head when this report was generated: entry {audit_head[0]}, hash `{audit_head[1]}`. Check a "
        f"shared copy with `valkyrie-ir verify CASE --expect-head {audit_head[1]}` (the report's own entry follows "
        f"it).",
    ]
    return "\n".join(L) + "\n"
