"""Intake of Email Logs API JSON (``--source sendgrid-email-logs``).

A response file holds one or more responses: one JSON value, JSON Lines, values one after the other or a JSON array
of responses, plain or ``.gz``. Each response is recognized by its shape: a search (``messages``), a message detail
(``sg_message_id`` and ``events``) or an error body (a non-empty ``errors`` list). A search or a detail that also
holds an error (a filled ``errors`` of any type, ``error`` or ``message``) is an error body too: what it returned
is not known to be all there was. A file holding anything else, or error bodies only, is refused. The files kept next to it are read with it (``ingest.read_sidecar``): the response
headers (NAME.headers.txt or --headers), the request lines (NAME.request.txt or --request) and the search request
bodies (NAME.request.json or --request-body), each with one entry per response.

Stored: one row per response (sg_logs_response) with the offset, length and SHA-256 of its bytes and what its
request says it covers; the message records (sg_logs_message: a search's messages and a detail's own fields); the
events of the details (sg_logs_event); and the records
that could not be stored (sg_logs_reject: an element that is not an object, a message without sg_message_id, an
event without an event name, an object with a key given twice, a string with an unpaired surrogate escape or a
record nested too deeply). A response whose HTTP status is 300 or more, or that is an error body, is stored as
failed and the records it holds are rejected. A search response that gives 'messages' more than once is stored
as failed too (which messages it returned is not known), and the messages of every copy are rejected. A response
whose request line or request body is not that of its request is stored with the reason (request_mismatch;
mismatch.py). Text read from the evidence reaches the manifest, the messages and the store with every e-mail address
in it replaced with <email>: error messages (of which at most ERROR_READ characters are read), request lines and
the key names a refusal lists. ``derive`` reads a file and the files read with it into response rows and staged
records; ``verify`` calls it again (checks.py).
"""

import json
import re
from pathlib import Path

from valkyrie_ir.sendgrid.emaillogs import mismatch as M
from valkyrie_ir.sendgrid.emaillogs import query as Q
from valkyrie_ir.sendgrid.emaillogs import reader as R
from valkyrie_ir.sendgrid.emaillogs.store import event_fields, message_fields, number_texts

SOURCE_TYPE = "sendgrid-email-logs"
OPTIONS = ("request", "request_body", "headers")
DETAIL_EVENT_CAP = 100          # the most events a message detail returns
ERROR_SHOWN = 200               # characters kept of an error message
ERROR_READ = 2000               # characters read of the messages of an error body, before addresses are replaced
ERROR_KEYS = ("errors", "error", "message")
REJECT_EXAMPLES = 20
SIDECARS = (("headers", "headers", (".headers.txt",)), ("request", "request", (".request.txt",)),
            ("request body", "request_body", (".request.json",)))
# What each activity field of a projected detail event is read from (analysis.projection_sql).
COLUMN_MAP = {
    "ts": "events[].timestamp", "event": "events[].event", "message_id": "sg_message_id",
    "recv_message_id": "events[event=received].recv_msgid",
    "api_key_id": "api_key_id, else events[event=received].api_key_id",
    "email": "events[].email, else to_email", "from_addr": "from_email", "subject": "subject",
    "originating_ip": "client_ip, else events[event=received].client_ip",
    "outbound_ip": "events[].ip (processed, dropped and delivery events), else outbound_ip (delivery events)",
    "outbound_ip_type": "outbound_ip_type (delivery events)", "reason": "events[].reason, else events[].response",
    "url": "events[].url", "asm_group_id": "events[].asm_group_id, else asm_group_id", "template_id": "template_id",
    "category": "events[].category, else category",
    "user_agent": "events[].useragent (open, click and unsubscribe events)",
}
RESPONSE_COLS = ["response_index", "kind", "byte_offset", "byte_length", "response_sha256", "http_status", "date_raw",
                 "date_utc", "ratelimit", "header_names", "request_line", "subuser_id", "query_state",
                 "window_lo_utc", "window_lo_incl", "window_hi_utc", "window_hi_incl", "statuses", "other_filters",
                 "limit_value", "limit_state", "messages", "full_page", "detail_message_id", "events", "events_at_cap",
                 "has_received", "has_processed", "records_rejected", "error_message", "request_mismatch"]
MESSAGE_STAGE = (("ordinal", "BIGINT"), ("response_index", "INTEGER"), ("json_pointer", "VARCHAR"),
                 ("kind", "VARCHAR"), ("raw", "VARCHAR"), ("nums", "VARCHAR"))
EVENT_STAGE = (("ordinal", "BIGINT"), ("response_index", "INTEGER"), ("json_pointer", "VARCHAR"),
               ("message_ordinal", "BIGINT"), ("raw", "VARCHAR"), ("nums", "VARCHAR"))
NOTHING = "; nothing was stored"


def _err():
    from valkyrie_ir.sendgrid.ingest import IntakeError
    return IntakeError


def check_options(opts: dict) -> None:
    given = [k for k in OPTIONS if opts.get(k) is not None]
    if given and int(opts.get("_files") or 1) > 1:
        raise _err()(f"{', '.join('--' + k.replace('_', '-') for k in given)} "
                     f"{'names' if len(given) == 1 else 'name'} what is read with one response file; intake the "
                     f"files one at a time, or keep NAME.headers.txt, NAME.request.txt and NAME.request.json next "
                     f"to each")
    if opts.get("request") is not None:
        try:
            R.request_lines(str(opts["request"]).encode("utf-8", errors="replace"), "--request")
        except R.ReadError as e:
            raise _err()(str(e)) from None


def _ts(dt) -> str:
    return f"{dt:%Y-%m-%d %H:%M:%S}"


def record_id_sql(sha: str, eid: int, repeated: bool, ordinal: str = "ordinal") -> str:
    """The record_id of a record: SHA-256 of the file's SHA-256 and the record number; for a repeated observation
    (a file whose content is already in the case) of the evidence number too, so its records have IDs of their
    own."""
    head = f"{sha}:{int(eid)}:" if repeated else f"{sha}:"
    return f"sha256('{head}' || CAST({ordinal} AS VARCHAR))"


def chunks(path: Path, comp: str, label):
    from valkyrie_ir.sendgrid.ingest import _file_chunks, _gzip_chunks
    return _gzip_chunks(path, label) if comp == "gzip" else _file_chunks(path)


def _copies(v: dict, key: str) -> list:
    """Every value ``v`` gives for ``key``: more than one when the object gives the key more than once."""
    rep = getattr(v, "repeated", None) or {}
    if key in rep:
        return list(rep[key])
    return [v[key]] if key in v else []


def _filled(x) -> bool:
    """Whether a value of 'errors', 'error' or 'message' says something: not null, false, a number equal to zero, or
    an empty string, array or object."""
    if x is None or x is False:
        return False
    if type(x) is R.Num:
        try:
            return float(x) != 0
        except (ValueError, OverflowError):
            return True
    if isinstance(x, str):
        return bool(x.strip())
    if isinstance(x, (list, dict)):
        return bool(x)
    if isinstance(x, (int, float)):
        return x != 0
    return True


def also_error(v: dict) -> bool:
    """Whether a search or detail response also holds an error: a filled 'errors' that is not a list (a non-empty
    list makes any response an error body), a filled 'error', or a filled 'message' (no response has one)."""
    return (any(_filled(x) and not isinstance(x, list) for x in _copies(v, "errors"))
            or any(_filled(x) for k in ("error", "message") for x in _copies(v, k)))


def _error_texts(v: dict, every: bool):
    """The message strings of an error body: of each element of its 'errors' lists; with ``every``, also of an
    'errors' that is a string or an object, of 'error', and of a top-level 'message'."""
    def of(x, deep: bool = True):
        if isinstance(x, dict):
            x = x.get("message")
            if isinstance(x, str):
                yield x
        elif isinstance(x, str):
            yield x
        elif isinstance(x, list) and deep:
            for y in x:
                yield from of(y, False)
    for errs in _copies(v, "errors"):
        if isinstance(errs, list) or every:
            yield from of(errs)
    if every:
        for key in ("error", "message"):
            for x in _copies(v, key):
                if isinstance(x, str):
                    yield x
                elif key == "error":
                    yield from of(x)


def error_message(v: dict, status, every: bool = False) -> str:
    """The message of a failed response as it is kept: the messages of its 'errors' (with ``every``, also those of
    an 'errors' that is no list, of 'error' and of 'message'), joined, with every e-mail address replaced with
    <email> (privacy.mask_evidence_text: '@' and the written-out forms such as 'name at domain.tld') before the text
    is cut at ERROR_SHOWN characters, and control characters replaced. At most ERROR_READ characters of the messages
    are read, so the work does not grow with a long message; a word cut there is left out, so that no part of an
    address stays."""
    parts, n = [], 0
    for m in _error_texts(v, every):
        m = m[:2 * ERROR_READ].strip()
        if not m or not R.encodable(m):
            continue
        parts.append(m)
        n += len(m) + 2
        if n > ERROR_READ:
            break
    text = "; ".join(parts)
    if len(text) > ERROR_READ:
        head = text[:ERROR_READ]
        if not text[ERROR_READ].isspace() and not head[-1].isspace():
            words = head.rsplit(None, 1)        # the last word is cut: it is left out
            head = words[0] if len(words) == 2 else ""
        text = head.strip() or f"a message of more than {ERROR_READ:,} characters without a space (not kept)"
    text = R.clean(R.mask(text), ERROR_SHOWN) if text else ""
    if not text:
        text = f"HTTP status {status}" if status is not None else "an error body without a message"
    return text


def _message_sql(eid: int, sha: str, repeated: bool, src: str, tz: str, bounds) -> str:
    f = message_fields(tz, _ts(bounds[0]), _ts(bounds[1]), "s.raw", n="s.nums")
    cols = ", ".join(f"{e} AS {c}" for c, e in f.items())
    return (f"SELECT {eid} AS evidence_id, s.ordinal, {record_id_sql(sha, eid, repeated, 's.ordinal')} AS record_id, "
            f"sha256(CAST(s.raw AS VARCHAR)) AS row_sha256, s.json_pointer, s.response_index, s.kind, "
            f"{cols}, s.raw FROM ({src}) s")


def _event_sql(eid: int, sha: str, repeated: bool, src: str, bounds) -> str:
    f = event_fields(_ts(bounds[0]), _ts(bounds[1]), "m.sg_message_id", "s.raw", n="s.nums")
    cols = ", ".join(f"{e} AS {c}" for c, e in f.items())
    return (f"SELECT {eid} AS evidence_id, s.ordinal, {record_id_sql(sha, eid, repeated, 's.ordinal')} AS record_id, "
            f"sha256(CAST(s.raw AS VARCHAR)) AS row_sha256, s.json_pointer, s.response_index, s.message_ordinal, "
            f"{cols}, s.raw FROM ({src}) s "
            f"LEFT JOIN sg_logs_message m ON m.evidence_id = {eid} AND m.ordinal = s.message_ordinal")


class _Records:
    """Stages the records of each response in file order and keeps the rejects."""

    def __init__(self, stage_m: "_Stage", stage_e: "_Stage", eid: int):
        self.m, self.e, self.eid = stage_m, stage_e, eid
        self.ordinal = 0
        self.rejects: list[list] = []
        self.drops = 0

    def _reject(self, ri: int, pointer: str, kind: str, reason: str) -> None:
        self.rejects.append([self.eid, ri, pointer, kind, reason])

    def repeated_messages(self, r: dict, v: "R.DupDict") -> None:
        """A search response that gives 'messages' more than once: which messages it returned is not known, so the
        messages of every copy are rejected."""
        ri = r["response_index"]
        copies = v.repeated["messages"]
        before = len(self.rejects)
        for c, msgs in enumerate(copies, 1):
            for j in range(len(msgs) if isinstance(msgs, list) else 0):
                self._reject(ri, f"#{ri}/messages/{j}", "message",
                             f"its response gives 'messages' {len(copies)} times (this is copy {c})")
        r["records_rejected"] = len(self.rejects) - before

    def in_error_body(self, r: dict, v: dict, why: str = "its response is an error body (a non-empty 'errors' list)"
                      ) -> None:
        """A failed response (an error body, or an HTTP status of 300 or more) that also holds messages or a detail's
        events: they are not read, and each is rejected, in every copy when 'messages' or 'events' is given more
        than once."""
        ri = r["response_index"]
        before = len(self.rejects)

        def each(key: str, kind: str, pointer: str) -> None:
            copies = _copies(v, key)
            for c, x in enumerate(copies, 1):
                more = f"; the response gives '{key}' {len(copies)} times, this is copy {c}" if len(copies) > 1 else ""
                for i in range(len(x) if isinstance(x, list) else 0):
                    self._reject(ri, f"{pointer}/{i}", kind, why + more)

        each("messages", "message", f"#{ri}/messages")
        if "sg_message_id" in v and any(isinstance(x, list) for x in _copies(v, "events")):
            self._reject(ri, f"#{ri}", "message", why)
            each("events", "event", f"#{ri}/events")
        r["records_rejected"] = len(self.rejects) - before

    def search(self, r: dict, v: dict) -> None:
        ri = r["response_index"]
        msgs = v["messages"]
        r["messages"] = len(msgs)
        before = len(self.rejects)
        for j, m in enumerate(msgs):
            ptr = f"#{ri}/messages/{j}"
            if not isinstance(m, dict):
                self._reject(ri, ptr, "message", f"{R.kind_of(m)}, not a message object")
            elif not isinstance(m.get("sg_message_id"), str) or not m["sg_message_id"].strip():
                self._reject(ri, ptr, "message", "no sg_message_id")
            else:
                raw, why = R.stored(m)
                if why:
                    self._reject(ri, ptr, "message", why)
                    continue
                self.ordinal += 1
                self.m.add([self.ordinal, ri, ptr, "search", raw, number_texts(m)])
        r["records_rejected"] = len(self.rejects) - before

    def detail(self, r: dict, v: dict) -> None:
        """A detail's message record and its events. has_received and has_processed say whether such an event is
        stored: an event that is rejected, or the events of a rejected detail, do not count."""
        ri = r["response_index"]
        events = v["events"]
        before = len(self.rejects)
        mid = v.get("sg_message_id")
        r["detail_message_id"] = mid.strip() if isinstance(mid, str) and R.encodable(mid) else None
        r["events"] = len(events)
        r["events_at_cap"] = len(events) >= DETAIL_EVENT_CAP
        r["has_received"] = r["has_processed"] = False
        top = {k: x for k, x in v.items() if k != "events"}
        why, raw = None, None
        if not isinstance(mid, str) or not mid.strip():
            why = "no sg_message_id"
        elif isinstance(v, R.DupDict):
            why = "duplicate key"
        else:
            raw, why = R.stored(top)
        if why:
            self._reject(ri, f"#{ri}", "message", why)
            copies = (v.repeated.get("events") if isinstance(v, R.DupDict) else None) or [events]
            for c, evs in enumerate(copies, 1):
                more = f"; the response gives 'events' {len(copies)} times, this is copy {c}" if len(copies) > 1 else ""
                for k in range(len(evs) if isinstance(evs, list) else 0):
                    self._reject(ri, f"#{ri}/events/{k}", "event", f"its message record is rejected ({why}{more})")
            r["records_rejected"] = len(self.rejects) - before
            return
        self.ordinal += 1
        mord = self.ordinal
        self.m.add([mord, ri, f"#{ri}", "detail", raw, number_texts(top)])
        for k, e in enumerate(events):
            ptr = f"#{ri}/events/{k}"
            if not isinstance(e, dict):
                self._reject(ri, ptr, "event", f"{R.kind_of(e)}, not an event object")
            elif not isinstance(e.get("event"), str) or not e["event"].strip():
                self._reject(ri, ptr, "event", "no event name")
            else:
                eraw, ewhy = R.stored(e)
                if ewhy:
                    self._reject(ri, ptr, "event", ewhy)
                    continue
                name = e["event"].strip().lower()
                if name == "drop":
                    self.drops += 1
                r["has_received"] = r["has_received"] or name == "received"
                r["has_processed"] = r["has_processed"] or name == "processed"
                self.ordinal += 1
                self.e.add([self.ordinal, ri, ptr, mord, eraw, number_texts(e)])
        r["records_rejected"] = len(self.rejects) - before


class _Stage:
    """Staged records as lines of fields joined with U+0001 (ordinal, response, JSON pointer, kind or message
    ordinal, canonical JSON, number texts), read back by DuckDB in one statement. Canonical JSON escapes control
    characters, so no field holds U+0001 or a line break."""

    def __init__(self, path: Path):
        self.path, self.max_line, self.rows = path, 0, 0
        self.f = open(path, "wb")

    def add(self, row) -> None:
        line = "\x01".join("" if x is None else str(x) for x in row).encode("utf-8") + b"\n"
        self.max_line = max(self.max_line, len(line))
        self.f.write(line)
        self.rows += 1

    def close(self) -> None:
        self.f.close()

    def remove(self) -> None:
        if not self.f.closed:
            self.f.close()
        self.path.unlink(missing_ok=True)


def _sidecars(case, path: Path, opts: dict) -> tuple[list[dict], list | None, list | None, list | None]:
    """The files read with ``path``: (manifest records, header blocks, request lines, request bodies), each None
    when no such file is kept. --request gives the request line of a single response and is recorded in the entry."""
    from valkyrie_ir.sendgrid.ingest import read_sidecar
    records, parsed = [], {}
    for role, opt, suffixes in SIDECARS:
        if role == "request" and opts.get("request") is not None:
            parsed[role] = R.request_lines(str(opts["request"]).encode("utf-8", errors="replace"), "--request")
            continue
        got = read_sidecar(case, path, role, opts.get(opt) if role != "request" else None, suffixes)
        if got is None:
            parsed[role] = None
            continue
        rec, data = got
        records.append(rec)
        name = rec.get("path") or role
        parsed[role] = (R.header_blocks(data, name) if role == "headers" else
                        R.request_lines(data, name) if role == "request" else R.request_bodies(data, name))
    return records, parsed["headers"], parsed["request"], parsed["request body"]


def first_character(path: Path, comp: str, label: str) -> str | None:
    from valkyrie_ir.sendgrid.ingest import first_character as first
    return first(path, comp, label)


ALSO_ERROR = "its response also holds an error (a filled 'errors', 'error' or 'message')"
NOT_LOGS = ("not an Email Logs response: a search holds 'messages', a message detail 'sg_message_id' and 'events', "
            "an error body 'errors'")


def _refuse(label, i: int, v) -> R.ReadError:
    hint = ""
    if isinstance(v, dict):
        if "stats" in v and "date" in v:
            hint = " (it has 'date' and 'stats': a Stats API response; intake it with --source sendgrid-stats-json)"
        elif v:
            # A key can hold data (an address as a key): such a key is named by its place in the object only.
            from valkyrie_ir.sendgrid.privacy import shown_key
            place = {k: n for n, k in enumerate(v, 1)}
            hint = (f" (its keys: {', '.join(R.clean(shown_key(k, place[k], limit=40), 80) for k in sorted(v)[:8])}"
                    f"{', ...' if len(v) > 8 else ''})")
        return R.ReadError(f"{label}: response {i:,} is {NOT_LOGS}{hint}")
    return R.ReadError(f"{label}: response {i:,} is {R.kind_of(v)}, {NOT_LOGS}")


def derive(chunk_iter, label, eid: int, blocks, lines, bodies, rec: _Records) -> list[dict]:
    """The response rows (RESPONSE_COLS) of a file, in file order, with the records of each response staged through
    ``rec``. ``blocks``, ``lines`` and ``bodies`` are the header blocks, request lines and request bodies read with
    the file, or None; each must hold one entry per response. Raises reader.ReadError for a file that is not Email
    Logs evidence."""
    try:
        data = R.read_all(chunk_iter, label)
    finally:
        close = getattr(chunk_iter, "close", None)
        if close:
            close()
    found = R.responses(data, label)
    del data
    n = len(found)
    if not n:
        raise R.ReadError(f"{label}: holds no response (an empty JSON array)")
    counts = [(what, len(xs)) for what, xs in (("response headers", blocks), ("request lines", lines),
                                               ("request bodies", bodies)) if xs is not None and len(xs) != n]
    if counts:
        raise R.ReadError(f"{label}: holds {n:,} response(s), but the files read with it hold "
                          + " and ".join(f"{k:,} {what}" for what, k in counts)
                          + "; each must hold one entry per response, in the same order")
    rows = []
    for i, x in enumerate(found, 1):
        v = x["value"]
        r = dict.fromkeys(RESPONSE_COLS)
        r.update(response_index=i, byte_offset=x["byte_offset"], byte_length=x["byte_length"],
                 response_sha256=x["response_sha256"], records_rejected=0)
        if blocks is not None:
            b = blocks[i - 1]
            r.update(http_status=b["status"], date_raw=b["date_raw"], date_utc=b["date_utc"],
                     ratelimit=json.dumps(b["ratelimit"], sort_keys=True) if b["ratelimit"] else None,
                     header_names=json.dumps(b["names"]))
        if lines is not None:
            r["request_line"] = R.kept_line(lines[i - 1])
        body = bodies[i - 1] if bodies is not None else None
        if not isinstance(v, dict):
            raise _refuse(label, i, v)
        status = r["http_status"]
        failed = status is not None and status >= 300
        is_error = any(isinstance(e, list) and e for e in _copies(v, "errors"))
        has_messages = any(isinstance(m, list) for m in _copies(v, "messages"))
        has_detail = "sg_message_id" in v and any(isinstance(e, list) for e in _copies(v, "events"))
        hybrid = not is_error and (has_messages or has_detail) and also_error(v)
        searched = False
        if is_error or hybrid or failed:
            r["kind"] = "error"
            r["error_message"] = error_message(v, status, every=True)
            if is_error:
                rec.in_error_body(r, v)
            elif hybrid:
                rec.in_error_body(r, v, ALSO_ERROR)
            else:
                rec.in_error_body(r, v, f"its response has HTTP status {status}")
            searched = body is not None
        elif has_messages:
            searched = True
            msgs = v["messages"]
            if "messages" in (getattr(v, "repeated", None) or {}):
                r["kind"] = "error"
                r["error_message"] = (f"the response gives 'messages' {len(v.repeated['messages'])} times, so which "
                                      f"messages it returned is not known")
                rec.repeated_messages(r, v)
            elif not isinstance(msgs, list):
                raise _refuse(label, i, v)
            elif any(isinstance(m, dict) and "msg_id" in m and "sg_message_id" not in m for m in msgs):
                raise R.ReadError(f"{label}: response {i:,} holds messages with 'msg_id' and no 'sg_message_id': an "
                                  f"Email Activity API response (GET /v3/messages), not an Email Logs response")
            else:
                r["kind"] = "search"
                rec.search(r, v)
                r["request_mismatch"] = M.request_reasons("search", r["request_line"], body, None)
        elif has_detail:
            if not isinstance(v["events"], list):
                raise _refuse(label, i, v)
            r["kind"] = "detail"
            rec.detail(r, v)
            r["subuser_id"] = R.request_subuser(r["request_line"]) if r["request_line"] else None
            r["request_mismatch"] = M.request_reasons("detail", r["request_line"], body, r["detail_message_id"])
        else:
            raise _refuse(label, i, v)
        if searched:
            if body is None:
                r["query_state"] = Q.NOT_RECORDED
            else:
                r.update(Q.read_body(body))
            if r["kind"] == "search":
                # A response holds at most 1,000 messages whatever limit was sent; without a limit that was
                # understood, only that maximum shows a full page.
                cap = min(r["limit_value"], Q.MAX_LIMIT) if r["limit_value"] is not None else Q.MAX_LIMIT
                r["full_page"] = r["messages"] >= cap
        rows.append(r)
    if all(r["kind"] == "error" for r in rows):
        raise R.ReadError(f"{label}: every response in the file is an error ({n:,} failed response(s), the first: "
                          f"{rows[0]['error_message']}), so it holds nothing to read; request the windows or "
                          f"messages again")
    return rows


def _insert_rows(con, table: str, cols: list[str], rows: list[list], types: dict | None = None) -> None:
    """Rows from Python lists, bound as one JSON parameter per column."""
    if not rows:
        return
    types = types or {}
    sel = ", ".join(f"unnest(from_json(?, '[\"{types.get(c, 'VARCHAR')}\"]')) AS {c}" for c in cols)
    con.execute(f"INSERT INTO {table} ({', '.join(cols)}) SELECT {sel}",
                [json.dumps([r[i] for r in rows], ensure_ascii=True, default=str) for i in range(len(cols))])


RESPONSE_TYPES = {"response_index": "INTEGER", "byte_offset": "BIGINT", "byte_length": "BIGINT",
                  "http_status": "INTEGER", "date_utc": "TIMESTAMP", "ratelimit": "JSON", "header_names": "JSON",
                  "window_lo_utc": "TIMESTAMP", "window_lo_incl": "BOOLEAN", "window_hi_utc": "TIMESTAMP",
                  "window_hi_incl": "BOOLEAN", "other_filters": "INTEGER", "limit_value": "BIGINT",
                  "messages": "INTEGER", "full_page": "BOOLEAN", "events": "INTEGER", "events_at_cap": "BOOLEAN",
                  "has_received": "BOOLEAN", "has_processed": "BOOLEAN", "records_rejected": "INTEGER"}


def _store_responses(con, eid: int, rows: list[dict]) -> None:
    ph = ", ".join("?" for _ in RESPONSE_COLS)
    con.executemany(f"INSERT INTO sg_logs_response (evidence_id, {', '.join(RESPONSE_COLS)}) VALUES ({eid}, {ph})",
                    [[r[c] for c in RESPONSE_COLS] for r in rows])


def ingest(case, con, path, comp, stats, entry, opts, label) -> dict:
    from valkyrie_ir.sendgrid.activity_json import _read_csv_sql
    from valkyrie_ir.sendgrid.ingest import _delete_rows, check_tz, plausible_range
    IntakeError = _err()
    eid, sha = entry["evidence_id"], entry["sha256"]
    repeated = entry.get("same_content_as") is not None
    tz = check_tz(con, opts.get("assume_tz") or "UTC")
    bounds = plausible_range()
    try:
        sidecars, blocks, lines, bodies = _sidecars(case, path, opts)
    except R.ReadError as e:
        raise IntakeError(f"{e}{NOTHING}") from None
    work = Path(opts["_work_dir"])
    work.mkdir(parents=True, exist_ok=True)
    sm = _Stage(case.guard_output(work / f"email-logs-{eid}-messages.csv"))
    se = _Stage(case.guard_output(work / f"email-logs-{eid}-events.csv"))
    rec = _Records(sm, se, eid)
    try:
        try:
            rows = derive(chunks(Path(path), comp, label), label, eid, blocks, lines, bodies, rec)
        except R.ReadError as e:
            raise IntakeError(f"{e}{NOTHING}") from None
        except RecursionError:
            raise IntakeError(f"{label}: a response is nested too deeply to read{NOTHING}") from None
        except OSError as e:
            raise IntakeError(f"{label}: cannot read ({e}){NOTHING}") from None
        sm.close()
        se.close()
        con.execute("BEGIN TRANSACTION")
        try:
            _store_responses(con, eid, rows)
            if sm.rows:
                src = "SELECT * FROM " + _read_csv_sql(sm.path, MESSAGE_STAGE, sm.max_line)
                con.execute(f"INSERT INTO sg_logs_message {_message_sql(eid, sha, repeated, src, tz, bounds)}")
            if se.rows:
                src = "SELECT * FROM " + _read_csv_sql(se.path, EVENT_STAGE, se.max_line)
                con.execute(f"INSERT INTO sg_logs_event {_event_sql(eid, sha, repeated, src, bounds)}")
            _insert_rows(con, "sg_logs_reject", ["evidence_id", "response_index", "json_pointer", "kind", "reason"],
                         rec.rejects, {"evidence_id": "INTEGER", "response_index": "INTEGER"})
            m_n, e_n, j_n = con.execute("""SELECT (SELECT count(*) FROM sg_logs_message WHERE evidence_id = ?),
                                                  (SELECT count(*) FROM sg_logs_event WHERE evidence_id = ?),
                                                  (SELECT count(*) FROM sg_logs_reject WHERE evidence_id = ?)""",
                                        [eid, eid, eid]).fetchone()
            # The manifest's counts come from the store: they must account for every record read.
            if (m_n, e_n, j_n) != (sm.rows, se.rows, len(rec.rejects)):
                raise IntakeError(f"{label}: {sm.rows:,} message record(s), {se.rows:,} event record(s) and "
                                  f"{len(rec.rejects):,} rejected record(s) were read, but the evidence store holds "
                                  f"{m_n:,}, {e_n:,} and {j_n:,} of this file{NOTHING}")
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            _delete_rows(con, [eid])
            raise
    finally:
        sm.remove()
        se.remove()
    kinds = {k: sum(1 for r in rows if r["kind"] == k) for k in ("search", "detail", "error")}
    searches = [r for r in rows if r["kind"] == "search"]
    details = [r for r in rows if r["kind"] == "detail"]
    lo = [r["window_lo_utc"] for r in rows if r["query_state"] == Q.READ and r["window_lo_utc"] and r["window_hi_utc"]]
    hi = [r["window_hi_utc"] for r in rows if r["query_state"] == Q.READ and r["window_lo_utc"] and r["window_hi_utc"]]
    iso = lambda t: f"{t:%Y-%m-%dT%H:%M:%S}" + (f".{t.microsecond:06d}" if t.microsecond else "") + "Z"   # noqa: E731
    c_unset, c_impl, c_assumed = con.execute(
        """SELECT count(*) FILTER (WHERE created_utc IS NULL AND coalesce(trim(created_raw), '') = ''),
                  count(*) FILTER (WHERE created_utc IS NULL AND coalesce(trim(created_raw), '') <> ''),
                  count(*) FILTER (WHERE created_assumed_tz)
           FROM sg_logs_message WHERE evidence_id = ? AND kind = 'search'""", [eid]).fetchone()
    e_unset, e_lo, e_hi = con.execute(
        """SELECT count(*) FILTER (WHERE ts_utc IS NULL), strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%SZ'),
                  strftime(max(ts_utc), '%Y-%m-%dT%H:%M:%SZ') FROM sg_logs_event WHERE evidence_id = ?""",
        [eid]).fetchone()
    projected = con.execute("SELECT count(*) FROM sg_logs_event WHERE evidence_id = ? AND event <> 'received'",
                            [eid]).fetchone()[0]
    out = {
        "assume_tz": tz,
        "responses": kinds,
        "messages_parsed": sm.rows,
        "events_parsed": se.rows,
        "records_parsed": sm.rows + se.rows,
        "records_rejected": len(rec.rejects),
        "reject_examples": [{"response": x[1], "json_pointer": x[2], "kind": x[3], "reason": x[4]}
                            for x in rec.rejects[:REJECT_EXAMPLES]],
        "failed_responses": [{"response": r["response_index"], "http_status": r["http_status"],
                              "error_message": r["error_message"]} for r in rows if r["kind"] == "error"
                             ][:REJECT_EXAMPLES],
        "search_windows": {"count": len(lo), "earliest_utc": iso(min(lo)) if lo else None,
                           "latest_utc": iso(max(hi)) if hi else None},
        "searches_without_request_body": sum(1 for r in searches if r["query_state"] == Q.NOT_RECORDED),
        "queries_not_understood": sum(1 for r in rows if r["query_state"] == Q.NOT_UNDERSTOOD),
        "full_pages": sum(1 for r in searches if r["full_page"]),
        "limits_above_maximum": sum(1 for r in searches if r["limit_state"] == Q.LIMIT_ABOVE),
        "limits_not_understood": sum(1 for r in searches if r["query_state"] != Q.NOT_RECORDED
                                     and r["limit_state"] == Q.NOT_UNDERSTOOD),
        "details_at_event_cap": sum(1 for r in details if r["events_at_cap"]),
        "details_without_received": sum(1 for r in details if not r["has_received"]),
        "details_without_processed": sum(1 for r in details if not r["has_processed"]),
        "drop_events": rec.drops,
        "created_without_time": c_unset,
        "created_unparsed_or_implausible": c_impl,
        "created_assumed_tz": c_assumed,
        "events_without_time": e_unset,
        "ts_min_utc": e_lo,
        "ts_max_utc": e_hi,
        "ts_plausible_range": {"from_utc": f"{bounds[0]:%Y-%m-%dT%H:%M:%SZ}",
                               "to_utc": f"{bounds[1]:%Y-%m-%dT%H:%M:%SZ}"},
        "headers_recorded": blocks is not None,
    }
    if projected:
        # The detail events that join the activity analysis (analysis.projection_sql): what each field is read from.
        from valkyrie_ir.sendgrid.schema import ALIASES
        out["column_map"] = dict(COLUMN_MAP)
        out["fields_not_in_export"] = sorted(f for f in ALIASES if f not in COLUMN_MAP)
    mismatches = M.manifest(con, eid, rows)
    if mismatches:
        out["request_mismatches"] = mismatches
    if opts.get("request") is not None:
        # The request line as it is kept (reader.kept_line): verify reads it from here again.
        out["request"] = R.kept_line(lines[0] if lines else str(opts["request"]))
    if sidecars:
        out["sidecars"] = sidecars
    return out
