"""The Event Webhook block in the full and the shareable report, and its CSV tables.

Full report: §3 (the batches per evidence file and form with their signature states, the batches that are not
valid with the reason of each, the events per webhook and type next to what the webhook settings say, the repeats
of one event, the forms of the timestamps, key names outside the documented fields, and the rejected records) and §4
(the analyzed records that only the batches hold). Webhook IDs, key sources and snapshot labels are in code spans,
and reasons have Markdown's active characters escaped; every such text comes from the block already shown as text
given at intake is shown (analysis._Show). Values of custom arguments are never shown.

Shareable report: counts only. Batches per form and signature state, events per SendGrid event type (names that
are not SendGrid event types are counted in one row), rejected records per reason, events without a usable
timestamp, repeats and the overlap with the activity exports. Never webhook IDs, key sources or SHA-256s, snapshot
labels, header values or key names.
"""

from valkyrie_ir.sendgrid.report import _table, clean, code, num, write_csv, write_csv_rows
from valkyrie_ir.sendgrid.webhook import analysis as A
from valkyrie_ir.sendgrid.webhook import intake as I
from valkyrie_ir.sendgrid.webhook import reader as R

JSON_ROWS = 1000          # rows of each list in the JSON report (the CSV tables hold every row)
BATCH_COLUMNS = ["evidence_id", "batch_index", "form", "signature_state", "checked", "signature_reason", "webhook",
                 "key_sha256", "key_source", "keys_tried", "signed_utc", "received_utc", "ts_header", "content_type",
                 "user_agent", "headers_total", "headers_kept", "had_authorization", "wire_format", "sorted_keys",
                 "body_bytes", "body_sha256", "byte_start", "byte_length", "value_sha256", "events",
                 "events_rejected", "first_event_utc", "last_event_utc"]


def _md(s, limit: int = 300) -> str:
    """Text in a Markdown table cell or sentence: control characters replaced, cut, Markdown's active characters
    escaped."""
    out = clean(s, limit).replace("\\", "\\\\")
    for ch in "|`*_[]<>#~":
        out = out.replace(ch, "\\" + ch)
    return out


def _states(st: dict) -> str:
    return ", ".join(f"{n:,} {s}" for s, n in st.items()) or "none"


def _span(lo, hi) -> str:
    if not lo:
        return "no usable time"
    return lo if lo == hi else f"{lo} to {hi}"


def render(block: dict, top: int, where: str) -> list[str]:
    if where == "coverage":
        return _coverage(block, top)
    if where == "timeline":
        return _timeline(block)
    if where == "method":
        return METHOD
    return []


def _coverage(b: dict, top: int) -> list[str]:
    d = b["duplicates"]
    L = ["### Event Webhook batches", ""]
    L.append(f"Evidence {', '.join(map(str, b['evidence']))}: {b['batches_total']:,} batch(es) holding "
             f"{b['events_total']:,} event(s), {b['events_kept']:,} after the repeats of one event are removed; "
             f"{b['rejected_total']:,} record(s) could not be stored. Signature states: {_states(b['states'])}."
             + (f" {b['checked_at_report']:,} batch(es) were checked again when this report ran, with keys that were "
                f"not tried at intake; the store keeps what intake found." if b["checked_at_report"] else "")
             + " A valid signature shows that the key named signed the batch's bytes with its timestamp, not when the "
               "endpoint received them. Batches cover no time: an event they hold says nothing about the events "
               "they do not hold.")
    L.append("")
    L.append(f"Of the {b['events_kept']:,} event(s) analyzed, {b['events_unverified']:,} are unverified: they come "
             f"from batches without a valid signature, so nothing in the evidence shows that SendGrid sent them as "
             f"they are."
             + (f" {b['batches_unsigned_where_expected']:,} batch(es) holding "
                f"{b['events_in_batches_unsigned_where_expected']:,} event(s) carry no signature that can be checked "
                f"although one is expected (a verification key for their webhook is in the case, or other batches of "
                f"the same file carry signatures)." if b["batches_unsigned_where_expected"] else ""))
    L.append("")
    L += _table(["Evidence", "Form", "Batches", "Events", "Rejected", "Signature states", "Webhook", "Key from",
                 "Signed (UTC)", "Event times (UTC)"],
                [[g["evidence_id"], g["form"], num(g["batches"]), num(g["events"]), num(g["events_rejected"]),
                  _states(g["states"]),
                  ", ".join([code(w, 80) for w in g["webhooks"][:5]]
                            + ([f"and {len(g['webhooks']) - 5:,} more"] if len(g["webhooks"]) > 5 else [])
                            + ([f"not recorded ({g['webhook_not_recorded']:,})"] if g["webhook_not_recorded"]
                               else [])),
                  ", ".join([code(k, 200) for k in g["key_sources"][:3]]
                            + ([f"and {len(g['key_sources']) - 3:,} more"] if len(g["key_sources"]) > 3 else []))
                  or "none",
                  _span(g["signed_from"], g["signed_to"]) if g["form"] != "events-only" else "n/a",
                  _span(g["events_from"], g["events_to"])] for g in b["per_evidence"]])
    L.append("")
    flags = []
    if b["batches_without_events"]:
        flags.append(f"{b['batches_without_events']:,} POST(s) are not one JSON array of event objects (a probe, a "
                     f"health check or a request SendGrid did not send): each is a batch without events and one "
                     f"rejected record")
    n = sum(g["without_wire_format"] for g in b["per_evidence"])
    if n:
        flags.append(f"{n:,} body(ies) are not in the form SendGrid signs (compact JSON, events separated by a comma "
                     f"and CR LF, ending in CR LF)")
    if b["batches_with_authorization"]:
        flags.append(f"{b['batches_with_authorization']:,} POST(s) carry an Authorization header, whose value is "
                     f"not kept")
    if b["batches_with_header_names_not_kept"]:
        flags.append(f"{b['batches_with_header_names_not_kept']:,} POST(s) have more than {R.MAX_HEADER_NAMES} "
                     f"request headers, of which the names beyond that are not kept")
    if b["signed_before_an_event"] or b["signed_over_25h_after_an_event"]:
        flags.append(f"{b['signed_before_an_event']:,} batch(es) were signed before one of their events and "
                     f"{b['signed_over_25h_after_an_event']:,} more than 25 hours after one")
    if flags:
        L += ["Of the batches: " + "; ".join(flags) + ".", ""]
    rows = [r for r in b["batch_rows"] if r["signature_state"] != "valid"]
    if rows:
        shown = rows[:max(top, 25)]
        L.append(f"Batches without a valid signature, in file order. Showing {len(shown):,} of {len(rows):,}; every "
                 f"batch is in `webhook_batches.csv`.")
        L.append("")
        L += _table(["Evidence", "Batch", "State", "Reason", "Webhook", "Events"],
                    [[r["evidence_id"], r["batch_index"], r["signature_state"]
                      + (" (checked at report time)" if r["checked"] == "report" else ""),
                      _md(r["signature_reason"], 400), code(r["webhook"], 80) if r["webhook"] else "not recorded",
                      num(r["events"])] for r in shown])
        L.append("")
    types = b["event_types"]
    if types:
        shown = types[:max(top, 40)]
        L.append(f"Events per webhook and type, after the repeats are removed, next to what the snapshot of the "
                 f"webhook settings nearest in time says the webhook sends. Showing {len(shown):,} of "
                 f"{len(types):,} row(s); all are in `webhook_event_types.csv`."
                 + (f" {b['names_not_event_types']['events']:,} event(s) have a name that is not a SendGrid event "
                    f"type ({b['names_not_event_types']['names']:,} name(s)); the {A.SHOWN} most common are listed, "
                    f"cut at {A.NAME_SHOWN} characters." if b["names_not_event_types"]["events"] else ""))
        L.append("")
        L += _table(["Webhook", "Event", "Events", "First (UTC)", "Last (UTC)", "What the settings say"],
                    [[code(r["webhook"], 80) if r["webhook"] else "not recorded",
                      code(r["event"], 60) if r.get("not_an_event_type") and not str(r["event"]).startswith("(")
                      else _md(r["event"], 60), num(r["events"]), r["first_utc"] or "", r["last_utc"] or "",
                      _md(r["configured"], 400)] for r in shown])
        L.append("")
    L.append(f"Repeats: {d['repeats_removed']:,} copy(ies) of {d['events_repeated']:,} event(s) delivered more than "
             f"once (the same sg_event_id, event, message, recipient and second) are left out; "
             f"{d['differing_copies']:,} of them differ from the copy kept in other fields; the copy kept is one from "
             f"a batch whose signature was valid at intake when there is one "
             f"({d['differing_copies_kept_valid']:,} of them), else the first"
             + (f", and {d['differing_copies_valid_left_out']:,} left out come from a batch that is valid only in "
                f"this report's check" if d["differing_copies_valid_left_out"] else "") + ". "
             f"{d['ids_on_different_events']:,} sg_event_id value(s) are on events that differ in event, message, "
             f"recipient or time ({d['events_with_shared_id']:,} event(s), not merged). "
             f"{d['events_without_id']:,} event(s) have no sg_event_id and are kept as they are."
             + (" The copies are listed in `webhook_duplicates.csv` with the signature state of the batch of each."
                if d["repeats_removed"] or d["ids_on_different_events"] else ""))
    L.append("")
    forms = ", ".join(f"{n:,} {clean(f, 30)}" for f, n in sorted(b["ts_forms"].items(), key=lambda x: (-x[1], x[0])))
    L.append(f"Event times as written: {forms or 'none'}. {b['ts_unparsed']:,} event(s) have a time that could not "
             f"be read and {b['ts_implausible']:,} an implausible one; they are in no time-based result."
             + (f" {b['ts_assumed_tz']:,} time(s) are text without a time zone and were read as "
                f"{', '.join(clean(z, 40) for z in b['ts_assumed_zones'])}." if b["ts_assumed_tz"] else "")
             + (f" {b['capitalized_events']:,} event name(s) not in lower case are read in lower case."
                if b["capitalized_events"] else ""))
    L.append("")
    if b["events_with_extra_keys"]:
        names = ", ".join(f"{code(x['key'], A.NAME_SHOWN)} ({x['events']:,})" for x in b["extra_keys"])
        L.append(f"{b['events_with_extra_keys']:,} event(s) hold top-level keys outside the documented event fields "
                 f"({b['extra_keys_total']:,} name(s)): custom arguments, or fields this version does not know. Their "
                 f"values are kept verbatim in the store and not shown. Most common names: {names}.")
        L.append("")
    if b["rejected"]:
        L.append(f"Records that could not be stored, by reason ({b['rejected_total']:,} in all; every one is in "
                 f"`webhook_rejected_records.csv` with its JSON pointer: `#3/5` is element 5, counted from 0, of the "
                 f"third body; `#3/body/5` the same in a logged POST; `#7` the seventh value of the file).")
        L.append("")
        L += _table(["Reason", "Records", "First"],
                    [[_md(r["reason"], 300), num(r["records"]),
                      f"evidence {r['first_evidence']}, {code(r['first_pointer'], 60)}"] for r in b["rejected"]])
        L.append("")
    return L


def _timeline(b: dict) -> list[str]:
    o = b["overlap"]
    L = ["### Webhook events in the timeline", ""]
    if not o["activity_exports"]:
        L.append(f"The case holds no activity export: the {o['webhook_only']:,} analyzed record(s) with a copy in the "
                 f"Event Webhook batches ({_span(o['webhook_only_from_utc'], o['webhook_only_to_utc'])}) are in no "
                 f"export, and no time is covered.")
        return L + [""]
    L.append(f"Of the analyzed records with a copy in the Event Webhook batches, {o['with_activity_copy']:,} also "
             f"have a copy in an activity export and are counted once. {o['webhook_only']:,} are in no activity "
             f"export"
             + (f" ({_span(o['webhook_only_from_utc'], o['webhook_only_to_utc'])}); "
                f"{o['webhook_only_outside_exports']:,} of them lie in time no export covers, and "
                f"{o['webhook_only'] - o['webhook_only_outside_exports']:,} in time an export covers or have no usable "
                f"time" if o["webhook_only"] else "")
             + ". A record that only the batches hold has no API key ID and no client IP.")
    return L + [""]


METHOD = [
    "- Event Webhook: the signature of a batch is checked offline: ECDSA over P-256 with SHA-256 of the timestamp "
    "header's bytes followed by the body's bytes, against the key in --public-key-file and the keys that "
    "configuration snapshots hold for the batch's webhook (every key in the snapshots when its webhook is not "
    "recorded). `valid`: a key in the case signed these bytes with this timestamp. `invalid`: no key tried verifies "
    "it although the body has the form SendGrid signs. `does not verify`: no key tried verifies it and the body is "
    "not in that form, so it was probably re-encoded after receipt. `not checkable`: no raw body, a signature or "
    "timestamp header that was not kept or is malformed, or a POST that is not an array of events. `not checked`: no "
    "verification key for it is in the case. The store keeps the state intake found; this report checks the batches "
    "that are not valid again with the keys in the case now.",
    "- Event Webhook: an event delivered more than once (the same sg_event_id, event, message, recipient and second) "
    "is counted once across the webhook files. The copy kept is one from a batch whose signature was valid at "
    "intake when there is one, then the first by evidence SHA-256 and event number. An event from a batch without a "
    "valid signature is unverified. "
    "The other events join the activity records, where an event also in an activity export is counted once. Batches "
    "cover no time.",
    "- Event Webhook: the settings a webhook's events are compared with are those of the configuration snapshot "
    "nearest in time to the last event of each type.",
]


# ----- tables ------------------------------------------------------------------------------------------------------

def _batch_table(rows: list[dict]):
    for i in range(0, len(rows), 10_000):
        yield [[(", ".join(r[c]) if c == "keys_tried" and r[c] else r[c]) for c in BATCH_COLUMNS]
               for r in rows[i:i + 10_000]]


def _type_rows(b: dict) -> list[dict]:
    return [{k: r.get(k) for k in ("webhook", "event", "events", "first_utc", "last_utc", "configured", "snapshot",
                                   "settings_conflict", "not_sent")} for r in b["event_types"]]


def write_tables(case, con, b: dict, res) -> list:
    outs = [write_csv_rows(case, res / "webhook_batches.csv", BATCH_COLUMNS, _batch_table(b["batch_rows"])),
            write_csv(case, res / "webhook_event_types.csv", _type_rows(b))]
    show = A._Show(con)

    def copies():
        cur = con.execute(A.DUP_SQL)
        while True:
            rows = cur.fetchmany(10_000)
            if not rows:
                return
            yield [[r[0], show(r[1], 200), *r[2:]] for r in rows]

    d = b["duplicates"]
    if d["repeats_removed"] or d["ids_on_different_events"]:
        outs.append(write_csv_rows(case, res / "webhook_duplicates.csv",
                                   A.DUP_COLUMNS, copies()))
    if b["rejected_total"]:

        def rejects():
            cur = con.execute("""SELECT evidence_id, batch_index, json_pointer, reason FROM sg_webhook_reject
                                 WHERE evidence_id IN (SELECT evidence_id FROM vk_wh_ids)
                                 ORDER BY evidence_id, batch_index, json_pointer""")
            while True:
                rows = cur.fetchmany(10_000)
                if not rows:
                    return
                yield rows

        outs.append(write_csv_rows(case, res / "webhook_rejected_records.csv",
                                   ["evidence_id", "batch_index", "json_pointer", "reason"], rejects()))
    return outs


def strip_for_json(b: dict) -> dict:
    """The block as the JSON report holds it: every list capped at JSON_ROWS rows, with its total next to it (the
    CSV tables hold every row)."""
    js = dict(b)
    for key in ("batch_rows", "event_types", "per_evidence"):
        js[key] = b[key][:JSON_ROWS]
        js[key + "_total"] = len(b[key])
    return js


# ----- shareable ---------------------------------------------------------------------------------------------------

def shareable(con, a: dict, b: dict, top: int) -> dict | None:
    per = [{"evidence_id": g["evidence_id"], "form": g["form"], "batches": g["batches"], "events": g["events"],
            "events_rejected": g["events_rejected"], "events_without_usable_time": g["events_without_usable_time"],
            "batches_without_events": g["batches_without_events"],
            **{s.replace(" ", "_"): g["states"].get(s, 0) for s in I.STATES}} for g in b["per_evidence"]]
    types: dict[str, dict] = {}
    for r in b["event_types"]:
        name = A.OTHER_NAMES if r.get("not_an_event_type") else r["event"]
        t = types.setdefault(name, {"event": name, "events": 0, "first_utc": None, "last_utc": None})
        t["events"] += r["events"]
        for k, pick in (("first_utc", min), ("last_utc", max)):
            if r[k] and name != A.OTHER_NAMES:
                t[k] = pick(t[k] or r[k], r[k])
    webhooks = {w for g in b["per_evidence"] for w in g["webhooks"]}
    sb = {
        "batches_total": b["batches_total"],
        "events_total": b["events_total"],
        "events_kept": b["events_kept"],
        "forms": b["forms"],
        "states": b["states"],
        "checked_at_report": b["checked_at_report"],
        "events_unverified": b["events_unverified"],
        "batches_unsigned_where_expected": b["batches_unsigned_where_expected"],
        "events_in_batches_unsigned_where_expected": b["events_in_batches_unsigned_where_expected"],
        "batches_without_events": b["batches_without_events"],
        "webhooks": len(webhooks),
        "batches_without_webhook": sum(g["webhook_not_recorded"] for g in b["per_evidence"]),
        "per_evidence": per,
        "event_types": sorted((t for t in types.values() if t["events"]),
                              key=lambda t: (t["event"] == A.OTHER_NAMES, -t["events"], t["event"])),
        "names_not_event_types": b["names_not_event_types"],
        "duplicates": b["duplicates"],
        "overlap": b["overlap"],
        "rejected": [{"reason": r["reason"], "records": r["records"]} for r in b["rejected"]],
        "rejected_total": b["rejected_total"],
        "events_without_usable_time": b["events_without_usable_time"],
        "ts_unparsed": b["ts_unparsed"],
        "ts_implausible": b["ts_implausible"],
        "ts_assumed_tz": b["ts_assumed_tz"],
        "settings_conflicts": b["settings_conflicts"],
        "types_not_sent_without_events": sum(1 for r in b["event_types"] if r.get("not_sent")),
        "signed_before_an_event": b["signed_before_an_event"],
        "signed_over_25h_after_an_event": b["signed_over_25h_after_an_event"],
    }
    sb["read_first"] = _read_first(sb)
    return sb


def _read_first(sb: dict) -> list[str]:
    st = sb["states"]
    out = [f"Event Webhook: {sb['batches_total']:,} batch(es) holding {sb['events_total']:,} event(s) "
           f"({sb['events_kept']:,} after repeats are removed); signature states: {_states(st)}."]
    bad = sum(st.get(s, 0) for s in ("invalid", "does not verify"))
    if bad:
        out.append(f"Event Webhook: {bad:,} batch(es) do not verify with any key tried ({st.get('invalid', 0):,} "
                   f"with a body in the form SendGrid signs, {st.get('does not verify', 0):,} with a body that was "
                   f"probably re-encoded after receipt).")
    if st.get("not checked"):
        out.append(f"Event Webhook: {st['not checked']:,} batch(es) were not checked: no verification key for them is "
                   f"in the case.")
    if sb["batches_unsigned_where_expected"]:
        out.append(f"Event Webhook: {sb['batches_unsigned_where_expected']:,} batch(es) holding "
                   f"{sb['events_in_batches_unsigned_where_expected']:,} event(s) carry no signature that can be "
                   f"checked although one is expected.")
    if sb["events_unverified"]:
        out.append(f"Event Webhook: {sb['events_unverified']:,} of the {sb['events_kept']:,} event(s) analyzed are "
                   f"unverified: they come from batches without a valid signature.")
    if sb["rejected_total"]:
        out.append(f"Event Webhook: {sb['rejected_total']:,} record(s) could not be stored and are in no count "
                   f"({A.reject_reasons(sb['rejected'])}).")
    if sb["events_without_usable_time"]:
        out.append(f"Event Webhook: {sb['events_without_usable_time']:,} event(s) have no usable timestamp "
                   f"({sb['ts_unparsed']:,} could not be read, {sb['ts_implausible']:,} are implausible) and are in "
                   f"no time-based result.")
    if sb["settings_conflicts"]:
        out.append(f"Event Webhook: {sb['settings_conflicts']:,} event type(s) of a webhook have events in its "
                   f"batches although the snapshot of its settings nearest in time says it does not send them.")
    o = sb["overlap"]
    if o["webhook_only"] and o["activity_exports"]:
        out.append(f"Event Webhook: {o['webhook_only']:,} analyzed record(s) are in the webhook batches and in no "
                   f"activity export, {o['webhook_only_outside_exports']:,} of them in time no export covers.")
    return out


def render_shareable(sb, top: int, where: str) -> list[str]:
    if where == "coverage":
        d = sb["duplicates"]
        L = ["### Event Webhook batches", "",
             f"{sb['batches_total']:,} batch(es) of {sb['webhooks']:,} webhook(s)"
             + (f" ({sb['batches_without_webhook']:,} batch(es) whose webhook is not recorded)"
                if sb["batches_without_webhook"] else "")
             + f", holding {sb['events_total']:,} event(s), {sb['events_kept']:,} after the repeats of one event are "
               f"removed ({d['repeats_removed']:,} copy(ies) left out). Signature states: {_states(sb['states'])}."
             + (f" {sb['checked_at_report']:,} were checked again when this report ran, with keys that were not "
                f"tried at intake." if sb["checked_at_report"] else "")
             + f" {sb['events_unverified']:,} of the event(s) analyzed are unverified (from batches without a valid "
               f"signature)."
             + f" {sb['rejected_total']:,} record(s) could not be stored"
             + (f" ({A.reject_reasons(sb['rejected'])})" if sb["rejected"] else "")
             + f"; {sb['events_without_usable_time']:,} event(s) have no usable timestamp. A valid signature shows "
               f"that a verification key in the case signed the batch's bytes with its timestamp, not when the "
               f"endpoint received them.", ""]
        L += _table(["Evidence", "Form", "Batches", "Events", "Rejected", "Without usable time", "Valid", "Invalid",
                     "Does not verify", "Not checkable", "Not checked"],
                    [[g["evidence_id"], g["form"], num(g["batches"]), num(g["events"]), num(g["events_rejected"]),
                      num(g["events_without_usable_time"]), num(g["valid"]), num(g["invalid"]),
                      num(g["does_not_verify"]), num(g["not_checkable"]), num(g["not_checked"])]
                     for g in sb["per_evidence"][:max(top, 25)]])
        if len(sb["per_evidence"]) > max(top, 25):
            L += ["", f"Showing {max(top, 25):,} of {len(sb['per_evidence']):,} file(s); all are in "
                      f"`webhook_batches.csv`."]
        return L + [""]
    if where == "totals":
        if not sb["event_types"]:
            return []
        L = ["### Event Webhook events per type", "",
             "Events in the webhook batches after repeats are removed, per SendGrid event type"
             + (f"; the {sb['names_not_event_types']['events']:,} event(s) whose name is not a SendGrid event type "
                f"are counted in one row and their names are not shown" if sb["names_not_event_types"]["events"]
                else "") + ".", ""]
        L += _table(["Event", "Events", "First (UTC)", "Last (UTC)"],
                    [[code(t["event"], 40) if t["event"] != A.OTHER_NAMES else t["event"], num(t["events"]),
                      t["first_utc"] or "", t["last_utc"] or ""] for t in sb["event_types"]])
        return L + [""]
    if where == "method":
        return ["- Event Webhook: an event delivered more than once is counted once; a signature state is the "
                "result of an offline check of the batch's bytes against the verification keys in the case. Webhook "
                "IDs, keys, request headers and custom arguments are not shown."]
    return []


def write_shareable_tables(case, con, sb, res) -> list:
    return [write_csv(case, res / "webhook_batches.csv", sb["per_evidence"]),
            write_csv(case, res / "webhook_event_types.csv", sb["event_types"])]
