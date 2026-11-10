"""The Email Logs pack: ``POST /v3/logs`` search responses and ``GET /v3/logs/{sg_message_id}`` message details
(``--source sendgrid-email-logs``).

The module is the pack's interface to valkyrie_ir.sendgrid.sources: intake (intake.py, reader.py, query.py), the
store tables (store.py), the checks of the store (checks.py), the analysis block ``email_logs`` and the projection
of detail events into the activity analysis (analysis.py, windows.py), and the reports (report.py).
"""

from valkyrie_ir.sendgrid.emaillogs import analysis as _analyze
from valkyrie_ir.sendgrid.emaillogs import intake as _ingest
from valkyrie_ir.sendgrid.emaillogs import report as _render
from valkyrie_ir.sendgrid.emaillogs.store import RECORD_TABLES, SCHEMA, TABLES

__all__ = ["KEY", "SOURCE_TYPES", "OPTIONS", "READS_SIDECARS", "TABLES", "SCHEMA", "RECORD_TABLES",
           "SHAREABLE_HOLDS", "SHAREABLE_LEAVES_OUT"]

KEY = "email_logs"
SOURCE_TYPES = (_ingest.SOURCE_TYPE,)
OPTIONS = _ingest.OPTIONS
READS_SIDECARS = True
SHAREABLE_HOLDS = _render.SHAREABLE_HOLDS
SHAREABLE_LEAVES_OUT = _render.SHAREABLE_LEAVES_OUT

check_options = _ingest.check_options
ingest = _ingest.ingest
check_store = _analyze.check_store
verify_store = _analyze.verify_store
projection_sql = _analyze.projection_sql


def intake_lines(entry: dict) -> list[str]:
    r = entry.get("responses") or {}
    out = [f"{r.get('search', 0):,} search(es), {r.get('detail', 0):,} message detail(s), {r.get('error', 0):,} "
           f"failed",
           f"{entry.get('messages_parsed', 0):,} message record(s) and {entry.get('events_parsed', 0):,} event "
           f"record(s) parsed, {entry.get('records_rejected', 0):,} rejected"]
    w = entry.get("search_windows") or {}
    if w.get("count"):
        out.append(f"search windows: {w['count']:,} with both bounds, {w['earliest_utc']} to {w['latest_utc']}")
    if r.get("detail"):
        out.append(f"message details: {entry.get('details_without_received', 0):,} without a received event, "
                   f"{entry.get('details_without_processed', 0):,} without a processed event, "
                   f"{entry.get('details_at_event_cap', 0):,} at the 100-event cap")
        if entry.get("ts_min_utc"):
            out.append(f"event time span {entry['ts_min_utc']} to {entry['ts_max_utc']}")
    mm = entry.get("request_mismatches")
    if mm:
        out.append(f"{mm['searches']:,} search(es) and {mm['details']:,} message detail(s) do not match the request "
                   f"recorded for them")
    if entry.get("same_content_as") is not None:
        out.append(f"same content as evidence {entry['same_content_as']}: read again as a repeated observation "
                   f"(its records have record IDs of their own and nothing is counted twice)")
    return out


def intake_warnings(entry: dict) -> tuple[list[str], list[str]]:
    eid = entry["evidence_id"]
    w, notes = [], []
    r = entry.get("responses") or {}
    if r.get("error"):
        first = (entry.get("failed_responses") or [{}])[0]
        # The message was masked when it was read (intake.error_message); it is masked again here, since a
        # manifest can have been written before that.
        from valkyrie_ir.sendgrid.privacy import mask_evidence_text
        w.append(f"evidence {eid}: {r['error']:,} response(s) failed (an error body, an error next to the records "
                 f"of a response, an HTTP status of 300 or more, or 'messages' given more than once); what they "
                 f"would have returned is not in the case (the first: response {first.get('response')}, "
                 f"{mask_evidence_text(str(first.get('error_message')))}). Request them again into a new file")
    mm = entry.get("request_mismatches")
    if mm:
        first = (mm.get("examples") or [{}])[0]
        bodies = (f"; its request bodies do not line up with its responses, so its {mm['other_searches_not_trusted']:,} "
                  f"other search(es) with a request body do not count as complete either"
                  if mm.get("request_bodies_do_not_line_up") else "")
        w.append(f"evidence {eid}: {mm['searches']:,} search(es) and {mm['details']:,} message detail(s) do not match "
                 f"the request recorded for them (the first: response {first.get('response')}, "
                 f"{first.get('reason')}): the files read with it describe other requests, so such a search does "
                 f"not count as complete{bodies}. Check that NAME.request.json and NAME.request.txt hold one entry "
                 f"per response, in the order of the responses")
    if entry.get("records_rejected"):
        ex = "; ".join(f"{x['json_pointer']}: {x['reason']}" for x in (entry.get("reject_examples") or [])[:3])
        w.append(f"evidence {eid}: {entry['records_rejected']:,} record(s) rejected ({ex})")
    if entry.get("full_pages"):
        w.append(f"evidence {eid}: {entry['full_pages']:,} search(es) returned as many messages as their limit (at "
                 f"most 1,000) and are possibly truncated; search the halves of each such window into a new file")
    if entry.get("searches_without_request_body"):
        w.append(f"evidence {eid}: {entry['searches_without_request_body']:,} search response(s) have no request "
                 f"body (NAME.request.json or --request-body), so the window they cover is not recorded")
    if entry.get("queries_not_understood"):
        w.append(f"evidence {eid}: {entry['queries_not_understood']:,} search request(s) have a query, a subuser "
                 f"list or a key other than query, limit and subusers that was not understood, so what they cover "
                 f"is not known")
    if entry.get("limits_not_understood"):
        w.append(f"evidence {eid}: {entry['limits_not_understood']:,} search request(s) have a limit that is not a "
                 f"whole number from 1 to 1,000, so what they cover is not known")
    if entry.get("limits_above_maximum"):
        notes.append(f"evidence {eid}: {entry['limits_above_maximum']:,} search request(s) have a limit above the "
                     f"documented 1,000; a response holding 1,000 messages is possibly truncated")
    if entry.get("details_at_event_cap"):
        notes.append(f"evidence {eid}: {entry['details_at_event_cap']:,} message detail(s) hold 100 events, the most "
                     f"a detail returns: their oldest events can be missing")
    if entry.get("created_unparsed_or_implausible"):
        w.append(f"evidence {eid}: {entry['created_unparsed_or_implausible']:,} search message(s) have a creation "
                 f"time that could not be read or is implausible; they count on no day")
    if entry.get("created_assumed_tz"):
        notes.append(f"evidence {eid}: {entry['created_assumed_tz']:,} creation time(s) carry no zone and were read "
                     f"in {entry.get('assume_tz') or 'UTC'}")
    if entry.get("drop_events"):
        notes.append(f"evidence {eid}: {entry['drop_events']:,} event(s) named 'drop' are read as 'dropped' in the "
                     f"analysis")
    if not entry.get("headers_recorded"):
        notes.append(f"evidence {eid}: no response headers are kept with it (NAME.headers.txt or --headers), so the "
                     f"HTTP status and the time of each response are not recorded")
    return w, notes


def recipient_sql() -> str:
    """Every recipient address the pack's tables hold (search messages, details and their events), as in sg_event."""
    return ("SELECT lower(trim(to_email)) AS email FROM sg_logs_message WHERE coalesce(trim(to_email), '') <> '' "
            "UNION SELECT lower(trim(email)) FROM sg_logs_event WHERE coalesce(trim(email), '') <> ''")


def analyze(case, con, a: dict, top: int) -> dict | None:
    return _analyze.analyze(case, con, a, top)


def render(block: dict, top: int, where: str) -> list[str]:
    return _render.render(block, top, where)


def write_tables(case, con, block: dict, res) -> list:
    return _render.write_tables(case, con, block, res)


def strip_for_json(block: dict) -> dict:
    return _render.strip_for_json(block)


def shareable(con, a: dict, block: dict, top: int) -> dict | None:
    return _render.shareable(con, a, block, top)


def render_shareable(sblock: dict, top: int, where: str) -> list[str]:
    return _render.render_shareable(sblock, top, where)


def write_shareable_tables(case, con, sblock: dict, res) -> list:
    return _render.write_shareable_tables(case, con, sblock, res)


def restricted_files(case, con, folder) -> list:
    return _render.restricted_files(case, con, folder)
