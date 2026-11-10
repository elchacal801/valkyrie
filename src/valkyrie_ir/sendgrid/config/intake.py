"""Intake of account configuration snapshots (``--source sendgrid-config``).

A snapshot file holds one or more API responses of one endpoint (the pages of a list, or the details of each key,
teammate or template): JSON values one after the other (JSON Lines among them), plain or ``.gz``. Each top-level
value is one response: several endpoints answer with a JSON array, so an array is never read as a list of responses.
The request line of each response (``GET URL``) is read from ``NAME.request.txt`` next to the file, or from
``--request`` for a file with one response. The response headers (``curl -D``) are read from ``NAME.headers.txt`` or
``--headers`` when they were kept: one header block per response. The endpoint comes from the request line, never
from the content, which must have that endpoint's shape (catalog.elements). Only GET requests to api.sendgrid.com or
api.eu.sendgrid.com for an endpoint of the catalog are read; a suppression list is refused, since it holds recipient
addresses.

Stored: one row per response (sg_cfg_response) with the offset, length and SHA-256 of its bytes, its request, HTTP
status, Date header and paging facts; one row per configuration object (sg_cfg_object) with what catalog.derive reads
from it; and the objects that could not be stored (sg_cfg_reject: an element that is not an object, an object with a
key given twice, a string with an unpaired surrogate escape, nesting too deep, no identity, or none of the fields
of its endpoint). A response that is an error body (a non-empty ``errors`` list), that has an HTTP status of 300 or
more, or that gives a key twice at its top level is stored as failed, and nothing is read from it. A file that holds
failed responses only is refused.
An element of a list that holds none of its endpoint's fields is rejected, a file in which no element of a response
does is refused, and so is the response of a request for one object (a key, a teammate, a template) that holds
another object than its request line names. ``read_file`` reads a file and the files read with it into rows;
``verify_store`` calls it again and compares.

The files of one snapshot label and view are one state of the account: a file whose collection time lies more than
SNAPSHOT_SPAN_S from that of a file the label already holds is refused. A request line given with ``--request`` is
kept in the store only; the manifest records its SHA-256. Text from the evidence or the command line in a message
or in the manifest has its e-mail addresses replaced (privacy.mask_evidence_text).
"""

import hashlib
import json
import os
import re
import zlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from valkyrie_ir.sendgrid.config import catalog
from valkyrie_ir.sendgrid.config.store import TIME_COLUMNS, check_store
from valkyrie_ir.sendgrid.emaillogs import reader as R

SOURCE_TYPE = "sendgrid-config"
PARENT = "parent account"
OPTIONS = ("request", "headers", "snapshot", "on_behalf_of")
DATE_TOLERANCE_S = 3600            # a Date header further than this from --collected-utc gets a warning
SNAPSHOT_SPAN_S = 3600             # the collection times of the files of one snapshot label lie within this
MAX_BYTES = 256 * 1024 * 1024      # decompressed bytes of one snapshot file
MAX_LABEL = 100                    # characters of a snapshot label or an on-behalf-of name
EXAMPLES = 20                      # failed responses and rejected objects named in the manifest
NOTHING = "; nothing was stored"
_REQUEST = re.compile(r"([A-Za-z]+)[ \t]+(\S+)")
_OBO = re.compile(r"(?:account-id[ \t]+\S+|\S+)")
RESPONSE_COLS = ("response_index", "kind", "endpoint", "request_line", "host", "region", "path", "query",
                 "byte_offset", "byte_length", "response_sha256", "http_status", "date_raw", "date_utc", "ratelimit",
                 "header_names", "objects", "page", "failed", "error_message", "records_rejected", "snapshot", "view",
                 "collected_utc")
OBJECT_COLS = ("ordinal", "record_id", "row_sha256", "json_pointer", "response_index", "kind", "object_key",
               *TIME_COLUMNS, "time_basis", "attrs", "raw")
_JSON_COLS = ("query", "ratelimit", "header_names", "page", "attrs", "raw")


def _error(msg: str):
    from valkyrie_ir.sendgrid.ingest import IntakeError
    return IntakeError(msg)


def _clean(s, limit: int = 200) -> str:
    return R.clean(s, limit)


def masked(s, limit: int = 200) -> str:
    """Text from the evidence or the command line as a message or the manifest shows it: e-mail addresses replaced
    with <email> before the text is cut, control characters replaced."""
    from valkyrie_ir.sendgrid import privacy
    return _clean(privacy.mask_evidence_text(str(s)), limit)


_URL_PARTS = re.compile(r"([/?&=;#,])")


def shown_line(line, limit: int = 160) -> str:
    """A request line as a message shows it: each part of its URL (between '/', '?', '&', '=', ';', '#' and ',')
    with an e-mail address in it replaced, so that the rest of the URL stays readable; then the whole line again,
    for an address written across parts."""
    from valkyrie_ir.sendgrid import privacy
    parts = [privacy.mask_evidence_text(x) for x in _URL_PARTS.split(str(line))]
    return masked("".join(parts), limit)


def span_text(seconds: float) -> str:
    """A distance between two collection times in words ('2 days', '3.5 hours', '1 hour', '40 minutes')."""
    s = abs(seconds)
    n, unit = (s / 86400, "day") if s >= 2 * 86400 else (s / 3600, "hour") if s >= 3600 else (round(s / 60), "minute")
    text = f"{n:,.1f}".removesuffix(".0")
    return f"{text} {unit}{'' if text == '1' else 's'}"


def _iso(dt) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(dt, datetime) else None


def _utc(s) -> datetime | None:
    """A manifest time ('2026-10-06T15:00:00Z', with or without a fraction) as naive UTC."""
    if not s:
        return None
    try:
        return datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


# ----- options ----------------------------------------------------------------------------------------------------

def view_of(opts: dict) -> str:
    """The view of a snapshot file: the parent account, or the subuser its requests were made on behalf of."""
    name = opts.get("on_behalf_of")
    return PARENT if name is None else f"on-behalf-of {' '.join(str(name).split())}"


def _printable(s: str) -> bool:
    import unicodedata
    return all(unicodedata.category(ch) not in ("Cc", "Cf", "Zl", "Zp", "Cs") for ch in s)


def check_options(opts: dict) -> None:
    if not opts.get("collected_utc"):
        raise _error("--source sendgrid-config: give --collected-utc, the time the responses were pulled (for "
                     "example --collected-utc 2026-10-06T15:00:00Z): a snapshot is the state of the account at that "
                     "time")
    if int(opts.get("_files") or 1) > 1:
        many = [f"--{k.replace('_', '-')}" for k in ("request", "headers") if opts.get(k) is not None]
        if many:
            raise _error(f"{' and '.join(many)} apply to one file; intake the files one at a time, or keep "
                         f"NAME.request.txt and NAME.headers.txt next to each file")
    if opts.get("request") is not None:
        parse_request(str(opts["request"]), "--request")
    snap = opts.get("snapshot")
    if snap is not None and (not snap.strip() or len(snap) > MAX_LABEL or not _printable(snap)):
        raise _error(f"--snapshot must be a label of 1 to {MAX_LABEL} characters without control characters (for "
                     f"example S1, or before-containment)")
    obo = opts.get("on_behalf_of")
    if obo is not None and (not _OBO.fullmatch(obo.strip()) or len(obo) > MAX_LABEL or not _printable(obo)):
        raise _error("--on-behalf-of must be the subuser name (or 'account-id ID') sent in the on-behalf-of header")


# ----- requests and headers ---------------------------------------------------------------------------------------

def parse_request(line: str, where: str) -> dict:
    """A request line ('GET URL') as {line, host, region, path, query, ep, params}. Refused: a line that is not a
    method and a URL, a method other than GET, a host other than SendGrid's API hosts, a suppression list, and a
    path that is not an endpoint of the catalog."""
    text = line.strip()
    m = _REQUEST.fullmatch(text)
    shown = repr(shown_line(text))
    if not m or len(text) > R.MAX_REQUEST_LINE or _clean(text, R.MAX_REQUEST_LINE + 10) != text:
        raise _error(f"{where}: {shown} is not 'METHOD URL' (for example 'GET "
                     f"https://api.sendgrid.com/v3/api_keys?limit=100')")
    method, url = m.group(1).upper(), m.group(2)
    if method != "GET":
        raise _error(f"{where}: {shown} is a {method} request; a configuration snapshot holds the responses of GET "
                     f"requests only")
    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower()
    except ValueError:
        raise _error(f"{where}: {shown} has a URL that cannot be read") from None
    if host not in catalog.HOSTS:
        raise _error(f"{where}: the host of {shown} is not api.sendgrid.com or api.eu.sendgrid.com, so the response "
                     f"is not read as SendGrid account configuration")
    path = catalog.normal_path(p.path)
    if catalog.suppression(path):
        raise _error(f"{where}: {shown} returns a suppression list, which holds recipient addresses; suppression "
                     f"lists are not read as account configuration")
    ep, params = catalog.match(path)
    if ep is None:
        raise _error(f"{where}: {shown} is not an endpoint this version reads as account configuration (the user "
                     f"guide lists the requests of a snapshot)")
    query = dict(parse_qsl(p.query, keep_blank_values=True))
    return {"line": f"GET {url}", "host": host, "region": catalog.HOSTS[host], "path": path, "query": query,
            "ep": ep, "params": params}


def request_lines(data: bytes, name: str) -> list[dict]:
    """The request lines of a request file, one per response, each parsed (parse_request)."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise _error(f"{name}: is not valid UTF-8 (byte {e.start + 1:,}), so it is not read as request lines") from None
    if text[:1] == "\ufeff":
        text = text[1:]
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        if line.strip():
            out.append(parse_request(line, f"{name}, line {i:,}"))
    return out


def header_blocks(data: bytes, label, name: str) -> list[dict]:
    """The response header blocks of a curl -D file, in order; interim (1xx) and proxy CONNECT blocks are skipped.
    Each block: status, date_raw, date_utc, ratelimit (the X-RateLimit-* headers, verbatim), names (every header
    name). No other header value is kept."""
    try:
        return R.header_blocks(data, name)
    except R.ReadError as e:
        raise _error(f"{e}{NOTHING}") from None


def _sidecars(case, path: Path, opts: dict) -> tuple[list[dict], list[dict] | None, list[dict] | None, str | None]:
    """(manifest records, request lines, header blocks, the name of the headers file) of the files read with
    ``path``. --request stands in for the request file of a file with one response."""
    from valkyrie_ir.sendgrid.ingest import read_sidecar
    records = []
    if opts.get("request") is not None:
        lines = [parse_request(str(opts["request"]), "--request")]
    else:
        got = read_sidecar(case, path, "request", None, (".request.txt",))
        if got is None:
            lines = None
        else:
            records.append(got[0])
            lines = request_lines(got[1], got[0].get("path") or "the request file")
    blocks, hdr_src = None, None
    got = read_sidecar(case, path, "headers", opts.get("headers"), (".headers.txt",))
    if got is not None:
        records.append(got[0])
        hdr_src = got[0].get("path") or "the headers file"
        blocks = header_blocks(got[1], path.name, hdr_src)
    return records, lines, blocks, hdr_src


# ----- reading a file ---------------------------------------------------------------------------------------------

class _OutOfRange(ValueError):
    pass


def plain(v):
    """A decoded value with its numbers as Python numbers (the reader keeps them as written). A number no float
    can hold raises _OutOfRange: it would not be valid JSON in the reports."""
    if isinstance(v, R.Num):
        text = str.__str__(v)
        if re.fullmatch(r"-?\d+", text):
            try:
                return int(text)
            except ValueError:   # more digits than Python converts (sys.get_int_max_str_digits)
                raise _OutOfRange(f"{text[:20]}… ({len(text.lstrip('-')):,} digits)") from None
        f = float(text)
        if f != f or f in (float("inf"), float("-inf")):
            raise _OutOfRange(text)
        return f
    if isinstance(v, dict):
        return {k: plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [plain(x) for x in v]
    return v


def _int(v) -> int | None:
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _token(url) -> str | None:
    """The page token of a URL ('page_token'), by which the pages of a list joined by '_metadata.next' chain."""
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        q = dict(parse_qsl(urlsplit(url.strip()).query, keep_blank_values=True))
    except ValueError:
        return None
    return q.get("page_token") or None


def _page(ep, query: dict, body, objs: list, count, url: str) -> dict:
    """The paging facts of a response: the limit sent (else the documented default), the offset, the number of
    elements it returned, the filters of its request, the cursor it was requested with and the cursor it gives for
    the next page. ``objs`` are its elements; ``body`` the response (None for a failed one)."""
    out = {"objects": int(count or 0), "limit": None, "offset": None, "filters": catalog.filters(ep, query),
           "cursor_sent": None, "next_cursor": None, "highest_id": None}
    if ep.paging in ("limit", "offset", "after_subuser_id", "lastSeenID"):
        lim = _int(query.get("limit")) if query.get("limit") not in (None, "") else None
        out["limit"] = lim if lim is not None else ep.default_limit
    if ep.paging == "offset":
        out["offset"] = 0 if query.get("offset") in (None, "") else _int(query.get("offset"))
    meta = body.get("_metadata") if isinstance(body, dict) and isinstance(body.get("_metadata"), dict) else {}
    if ep.paging == "after_subuser_id":
        out["cursor_sent"] = query.get("after_subuser_id") or None
        nxt = meta.get("next_params") if isinstance(meta.get("next_params"), dict) else {}
        out["next_cursor"] = catalog._str(nxt.get("after_subuser_id")) or None
    elif ep.paging == "lastSeenID":
        out["cursor_sent"] = query.get("lastSeenID") or None
        ids = [x["id"] for x in objs if isinstance(x, dict) and isinstance(x.get("id"), int)
               and not isinstance(x.get("id"), bool)]
        out["highest_id"] = max(ids) if ids else None
    elif ep.paging == "next":
        out["cursor_sent"] = _token(url)
        nxt = meta.get("next")
        if isinstance(nxt, str) and nxt.strip():
            # A next link without a page token cannot be followed by its token: the link itself is the cursor, and
            # no request matches it, so the list reads incomplete rather than complete.
            out["next_cursor"] = _token(nxt) or nxt.strip()
    return out


def record_id(sha: str, eid: int, repeated: bool, ordinal: int) -> str:
    """The record_id of an object: SHA-256 of the file's SHA-256 and the record number; for a repeated observation
    (a file whose content is already in the case) of the evidence number too, so its records have IDs of their own."""
    head = f"{sha}:{int(eid)}:" if repeated else f"{sha}:"
    return hashlib.sha256(f"{head}{ordinal}".encode()).hexdigest()


def _chunks(path: Path, comp: str, label):
    from valkyrie_ir.sendgrid.ingest import _file_chunks, _gzip_chunks
    return _gzip_chunks(path, label) if comp == "gzip" else _file_chunks(path)


def _read_bytes(path: Path, comp: str, label) -> bytes:
    parts, n = [], 0
    it = _chunks(path, comp, label)
    try:
        for c in it:
            n += len(c)
            if n > MAX_BYTES:
                raise R.ReadError(f"{label}: holds more than {MAX_BYTES:,} bytes of responses; pull the endpoint's "
                                  f"pages into several files")
            parts.append(c)
    finally:
        close = getattr(it, "close", None)
        if close:
            close()
    data = b"".join(parts)
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise R.ReadError(f"{label}: starts with a UTF-16 byte order mark; API responses are UTF-8 (save the "
                          f"response bytes unchanged)")
    return data


def _dup_message(v) -> str | None:
    rep = getattr(v, "repeated", None)
    if not rep:
        return None
    k = sorted(rep)[0]
    return f"the response gives {masked(k, 40)!r} {len(rep[k])} times, so what it returned is not known"


def split_responses(data: bytes, label) -> list[dict]:
    """Every response of a file, each top-level JSON value being one: {"value", "byte_offset", "byte_length",
    "response_sha256"}, the offset and length being those of the value's bytes in the (decompressed) file. Numbers
    are kept as written and a key given twice is kept with every value, as the Email Logs reader decodes them."""
    text = R.decode(data, label)
    start = R._WS.match(text, 1 if text[:1] == "\ufeff" else 0).end()
    if start >= len(text):
        raise R.ReadError(f"{label}: the file is empty")
    if text[start] == "<":
        raise R.ReadError(f"{label}: starts with '<' (an HTML or XML page, not a JSON response)")
    out, pos, at_char, at_byte = [], start, 0, 0
    while pos < len(text):
        try:
            v, end = R._DECODER.raw_decode(text, pos)
        except json.JSONDecodeError as e:
            raise R.ReadError(f"{label}: not JSON at line {text.count(chr(10), 0, e.pos) + 1:,} ({e.msg}), after "
                              f"{len(out):,} response(s)") from None
        except ValueError as e:
            raise R.ReadError(f"{label}: not JSON ({_clean(e, 200)}), after {len(out):,} response(s)") from None
        except RecursionError:
            raise R.ReadError(f"{label}: response {len(out) + 1:,} is nested too deeply to read") from None
        at_byte += len(text[at_char:pos].encode("utf-8"))
        b = text[pos:end].encode("utf-8")
        out.append({"value": v, "byte_offset": at_byte, "byte_length": len(b),
                    "response_sha256": hashlib.sha256(b).hexdigest()})
        at_char, at_byte = end, at_byte + len(b)
        pos = R._WS.match(text, end).end()
    return out


def read_file(path: Path, comp: str, label, lines, blocks, hdr_src, ctx: dict) -> dict:
    """Everything intake stores for one file, read from the file, its request lines and its header blocks: the rows
    of its responses and objects (as dicts of RESPONSE_COLS and OBJECT_COLS), its rejected objects, and the counts
    and notes of the manifest entry. ``ctx``: evidence_id, sha256, repeated, snapshot, view, collected (naive UTC),
    bounds (the plausible range) and tz (--assume-tz, None for UTC). Raises reader.ReadError or IntakeError for a
    file that is not a snapshot file."""
    data = _read_bytes(path, comp, label)
    vals = split_responses(data, label)
    del data
    if lines is None:
        raise _error(f"{label}: no NAME.request.txt is next to it and no --request was given, so which request "
                     f"returned it is not recorded; the endpoint is never guessed from the content{NOTHING}")
    if len(lines) != len(vals):
        raise _error(f"{label}: holds {len(vals):,} response(s), but {len(lines):,} request line(s) are read with "
                     f"it; each response needs its request line, in the same order{NOTHING}")
    if blocks is not None and len(blocks) != len(vals):
        raise _error(f"{label}: {hdr_src} holds {len(blocks)} response header block(s) for {len(vals)} "
                     f"response(s); each response needs its header block, in the same order{NOTHING}")
    kinds = list(dict.fromkeys(x["ep"].kind for x in lines))
    if len(kinds) > 1:
        raise _error(f"{label}: its request lines name {len(kinds)} endpoints "
                     f"({', '.join(catalog.TITLES[k] for k in kinds[:5])}); keep the responses of one endpoint in "
                     f"one file{NOTHING}")
    eid, sha, repeated = ctx["evidence_id"], ctx["sha256"], ctx["repeated"]
    bounds, tz = ctx["bounds"], ctx["tz"]
    responses, objects, rejects, notes = [], [], [], []
    unparsed = implausible = 0
    list_keys: dict[str, int] = {}
    pending_ids = no_scopes = 0
    filtered: set[str] = set()
    ordinal = misfits = 0

    def add(ep, obj, ptr: str, ri: int, params: dict, parent_id=None) -> dict | None:
        """Store one object, or reject it; returns what was derived from it."""
        nonlocal ordinal, unparsed, implausible, misfits
        if not isinstance(obj, dict):
            rejects.append([eid, ri, ptr, ep.kind, f"{R.kind_of(obj)}, not an object"])
            return None
        raw, why = R.stored(obj)
        if why:
            rejects.append([eid, ri, ptr, ep.kind, why])
            return None
        try:
            o = plain(obj)
        except _OutOfRange as e:
            raise _error(f"{label}: response {ri:,} holds a number out of range ({_clean(e, 60)}) at {ptr}"
                         f"{NOTHING}") from None
        why = catalog.misfit(ep, o)
        if why:
            misfits += 1
            rejects.append([eid, ri, ptr, ep.kind, why])
            return None
        if catalog.other_object(ep, o, params):
            param, fld = catalog.NAMED[ep.kind]
            raise _error(f"{label}: response {ri:,} holds another object than its request line names (GET "
                         f"{ep.template}: the {param} in the path and the '{fld}' of the object at {ptr} differ); "
                         f"each response needs its request line, in the same order{NOTHING}")
        der = catalog.derive(ep, o, params, bounds, parent_id, tz)
        if der["object_key"] is None:
            what = ("no 'token' or 'pending_id'" if ep.kind == "teammate_pending"
                    else f"no identity (its {ep.identity!r} is missing or is not a text or a whole number)")
            rejects.append([eid, ri, ptr, ep.kind, what])
            return None
        ordinal += 1
        probs = der["attrs"].get("time_problems") or {}
        unparsed += sum(1 for v in probs.values() if v == "unparsed")
        implausible += sum(1 for v in probs.values() if v == "implausible")
        row = {"ordinal": ordinal, "record_id": record_id(sha, eid, repeated, ordinal),
               "row_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(), "json_pointer": ptr,
               "response_index": ri, "kind": ep.kind, "object_key": der["object_key"],
               **{c: der["times"].get(c) for c in TIME_COLUMNS}, "time_basis": der["basis"],
               "attrs": json.dumps(der["attrs"], ensure_ascii=False, sort_keys=True), "raw": raw}
        objects.append(row)
        return {"plain": o, "attrs": der["attrs"]}

    for i, (x, req) in enumerate(zip(vals, lines), 1):
        v, ep = x["value"], req["ep"]
        r = dict.fromkeys(RESPONSE_COLS)
        r.update(response_index=i, kind=ep.kind, endpoint=ep.template, request_line=req["line"], host=req["host"],
                 region=req["region"], path=req["path"],
                 query=json.dumps(req["query"], ensure_ascii=False, sort_keys=True),
                 byte_offset=x["byte_offset"], byte_length=x["byte_length"], response_sha256=x["response_sha256"],
                 failed=False, records_rejected=0, snapshot=ctx["snapshot"], view=ctx["view"],
                 collected_utc=ctx["collected"])
        if blocks is not None:
            b = blocks[i - 1]
            r.update(http_status=b["status"], date_raw=b["date_raw"], date_utc=b["date_utc"],
                     ratelimit=json.dumps(b["ratelimit"], sort_keys=True) if b["ratelimit"] else None,
                     header_names=json.dumps(b["names"]))
        status = r["http_status"]
        is_error = isinstance(v, dict) and any(isinstance(e, list) and e for e in
                                               (getattr(v, "repeated", None) or {}).get("errors", [v.get("errors")]))
        dup = _dup_message(v)
        if is_error or (status is not None and status >= 300):
            from valkyrie_ir.sendgrid.emaillogs.intake import error_message
            r.update(failed=True, error_message=error_message(v if isinstance(v, dict) else {}, status))
        elif dup:
            r.update(failed=True, error_message=dup)
        else:
            try:
                els, key, note = catalog.elements(ep, v)
            except catalog.Shape as e:
                raise _error(f"{label}: response {i:,} {e}. Its request line is for GET {ep.template}: the "
                             f"content must have that endpoint's shape{NOTHING}") from None
            if key is not None:
                list_keys[key] = list_keys.get(key, 0) + 1
            if note and ep.kind != "template" and note not in notes:
                notes.append(note)
            before, misfits = len(rejects), 0
            stored = []
            for sfx, el in els:
                ptr = f"#{i}{sfx}"
                got = add(ep, el, ptr, i, req["params"])
                if got is None:
                    continue
                stored.append(got["plain"])
                if ep.kind == "teammate_pending" and got["plain"].get("token") in (None, ""):
                    pending_ids += 1
                if ep.kind == "api_key_detail" and got["attrs"].get("scopes") is None:
                    no_scopes += 1
                if ep.kind in ("template", "template_detail") and isinstance(got["plain"].get("versions"), list):
                    for j, ver in enumerate(el["versions"]):
                        add(catalog.TEMPLATE_VERSION, ver, f"{ptr}/versions/{j}", i, req["params"],
                            got["attrs"].get("id"))
            if els and misfits == len(els):
                x = rejects[before]
                raise _error(f"{label}: response {i:,} holds {len(els):,} element(s) and none of them is an object "
                             f"of GET {ep.template} (the first, {x[2]}: {x[4]}). Its request line is for GET "
                             f"{ep.template}: the content must have that endpoint's shape{NOTHING}")
            try:
                body = plain(v) if isinstance(v, dict) else None
            except _OutOfRange as e:
                raise _error(f"{label}: response {i:,} holds a number out of range ({_clean(e, 60)}){NOTHING}"
                             ) from None
            page = _page(ep, req["query"], body, stored, len(els), req["line"].split(None, 1)[1])
            filtered.update(page["filters"])
            r.update(objects=len(stored), records_rejected=len(rejects) - before,
                     page=json.dumps(page, ensure_ascii=False, sort_keys=True))
        responses.append(r)
    failures = [{"response": r["response_index"], "http_status": r["http_status"],
                 "error_message": r["error_message"]} for r in responses if r["failed"]]
    if len(failures) == len(responses):
        f = failures[0]
        raise _error(f"{label}: every response in the file is an error ({len(failures):,} failed response(s), the "
                     f"first: {f['error_message']}), so it holds nothing to read. The endpoint reads 'not pulled' in "
                     f"the snapshot unless another file of it is intaken with the same --snapshot{NOTHING}")
    if pending_ids:
        notes.append(f"{pending_ids:,} pending invite(s) carry no 'token' and are identified by their pending_id")
    if no_scopes:
        notes.append(f"{no_scopes:,} API key detail response(s) hold no 'scopes' list: the scopes of those keys are "
                     f"not known")
    if filtered:
        notes.append(f"requested with a filter ({', '.join(sorted(filtered))}): the response holds part of the list, "
                     f"and the endpoint reads 'filtered' unless the whole list is in the snapshot too")
    return {"responses": responses, "objects": objects, "rejects": rejects, "failures": failures,
            "unparsed": unparsed, "implausible": implausible, "list_keys": list_keys, "notes": notes,
            "kind": kinds[0], "endpoint": lines[0]["ep"].template, "host": lines[0]["host"],
            "region": "/".join(sorted({x["region"] for x in lines}))}


# ----- intake -----------------------------------------------------------------------------------------------------

def _insert(con, table: str, cols, rows: list[dict], eid: int) -> None:
    if not rows:
        return
    ph = ", ".join("?" for _ in cols)
    con.executemany(f"INSERT INTO {table} (evidence_id, {', '.join(cols)}) VALUES ({int(eid)}, {ph})",
                    [[r[c] for c in cols] for r in rows])


def ingest(case, con, path, comp, stats, entry, opts, label) -> dict:
    from valkyrie_ir.sendgrid.ingest import _delete_rows, check_tz, plausible_range
    eid, sha = entry["evidence_id"], entry["sha256"]
    tz = check_tz(con, opts.get("assume_tz") or "UTC")
    collected = entry.get("collected_utc")
    snapshot = opts.get("snapshot") or collected
    view = view_of(opts)
    intake_dt = _utc(entry.get("intake_utc"))
    bounds = plausible_range(intake_dt.replace(tzinfo=timezone.utc) if intake_dt else None)
    path = Path(path)
    check_span(case, eid, snapshot, view, collected, label)
    sidecars, lines, blocks, hdr_src = _sidecars(case, path, opts)
    ctx = {"evidence_id": eid, "sha256": sha, "repeated": entry.get("same_content_as") is not None,
           "snapshot": snapshot, "view": view, "collected": _utc(collected), "bounds": bounds,
           "tz": None if tz == "UTC" else tz}
    try:
        got = read_file(path, comp, label, lines, blocks, hdr_src, ctx)
    except R.ReadError as e:
        raise _error(f"{e}{NOTHING}") from None
    except RecursionError:
        raise _error(f"{label}: a response is nested too deeply to read{NOTHING}") from None
    except OSError as e:
        raise _error(f"{label}: cannot read ({e}){NOTHING}") from None
    con.execute("BEGIN TRANSACTION")
    try:
        _insert(con, "sg_cfg_response", RESPONSE_COLS, got["responses"], eid)
        _insert(con, "sg_cfg_object", OBJECT_COLS, got["objects"], eid)
        if got["rejects"]:
            con.executemany("INSERT INTO sg_cfg_reject VALUES (?, ?, ?, ?, ?)", got["rejects"])
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        _delete_rows(con, [eid])
        raise
    dates = sorted(r["date_utc"] for r in got["responses"] if r["date_utc"] is not None)
    out = {
        "snapshot": snapshot, "view": view, "kind": got["kind"], "endpoint": got["endpoint"], "host": got["host"],
        "region": got["region"], "assume_tz": tz,
        "responses": len(got["responses"]), "failed_responses": len(got["failures"]),
        "failures": got["failures"][:EXAMPLES],
        "records_parsed": len(got["objects"]), "records_rejected": len(got["rejects"]),
        "reject_examples": [{"response": x[1], "json_pointer": x[2], "reason": x[4]}
                            for x in got["rejects"][:EXAMPLES]],
        "date_headers": {"first_utc": _iso(dates[0]) if dates else None, "last_utc": _iso(dates[-1]) if dates else None,
                         "responses_without": (sum(1 for r in got["responses"] if r["date_utc"] is None)
                                               if blocks is not None else None)},
        "times_unparsed": got["unparsed"], "times_implausible": got["implausible"], "notes": got["notes"],
        "list_keys": got["list_keys"],
        "ts_plausible_range": {"from_utc": _iso(bounds[0]), "to_utc": _iso(bounds[1])},
    }
    if ctx["collected"] is not None:
        out["collected_utc_at_intake"] = _iso(ctx["collected"])   # what the store holds; 'verify' compares them
    if opts.get("request") is not None:
        # The line itself (its path or query can hold a username or an address) is kept in the store only.
        out["request_sha256"] = hashlib.sha256(lines[0]["line"].encode("utf-8", "surrogatepass")).hexdigest()
    if sidecars:
        out["sidecars"] = sidecars
    return out


def check_span(case, eid, snapshot, view, collected, label) -> None:
    """Refuse a file whose collection time lies more than SNAPSHOT_SPAN_S from that of a file its snapshot label and
    view already hold: the files of one label are read as one state of the account, so a second pull under the same
    label would be merged into the first (an object removed between them would read as present)."""
    mine = _utc(collected)
    if case is None or mine is None:
        return
    far = []
    for e in getattr(case, "evidence", None) or []:
        if e.get("role") != "parsed" or e.get("source_type") != SOURCE_TYPE or e.get("evidence_id") == eid \
                or e.get("snapshot") != snapshot or e.get("view") != view:
            continue
        t = _utc(e.get("collected_utc"))
        if t is not None and abs((t - mine).total_seconds()) > SNAPSHOT_SPAN_S:
            far.append((abs((t - mine).total_seconds()), e["evidence_id"], t))
    if far:
        gap, other, t = max(far)
        raise _error(f"{label}: snapshot {masked(snapshot, MAX_LABEL)!r} ({masked(view, MAX_LABEL + 20)}) already "
                     f"holds evidence {other}, collected {_iso(t)}, {span_text(gap)} from --collected-utc "
                     f"{_iso(mine)}. The files of one snapshot are one state of the account and must be collected "
                     f"within {span_text(SNAPSHOT_SPAN_S)} of each other: intake this pull with a new --snapshot "
                     f"label (or correct the collection time){NOTHING}")


def date_gap_s(entry: dict) -> float | None:
    """The largest distance, in seconds, between a response's Date header and the entry's collection time."""
    c = _utc(entry.get("collected_utc"))
    d = entry.get("date_headers") or {}
    ends = [_utc(d.get(k)) for k in ("first_utc", "last_utc")]
    if c is None or not any(ends):
        return None
    return max(abs((x - c).total_seconds()) for x in ends if x is not None)


# ----- verify -----------------------------------------------------------------------------------------------------

def _same(col: str, a, b) -> bool:
    if col in _JSON_COLS and isinstance(a, str) and isinstance(b, str):
        try:
            return json.loads(a) == json.loads(b)
        except ValueError:
            return a == b
    return a == b


def _stored_request(con, entry: dict) -> tuple[str | None, str | None]:
    """(the request line given with --request, None), read from the store and checked against the SHA-256 the
    manifest records for it; (None, problem) when the store no longer holds that line."""
    eid = entry["evidence_id"]
    row = con.execute("SELECT request_line FROM sg_cfg_response WHERE evidence_id = ? ORDER BY response_index LIMIT 1",
                      [eid]).fetchone()
    line = row[0] if row else None
    if not isinstance(line, str) \
            or hashlib.sha256(line.encode("utf-8", "surrogatepass")).hexdigest() != entry.get("request_sha256"):
        return None, (f"evidence {eid}: the request line in the store no longer matches the SHA-256 the manifest "
                      f"records for the --request given at intake, so its responses were not checked")
    return line, None


def _reread(con, case, entry: dict) -> tuple[dict | None, str | None]:
    """The rows intake stored for ``entry``, read again from the evidence file and the request lines and header
    blocks recorded for it; (None, problem) when they can no longer be read as at intake."""
    from valkyrie_ir.sendgrid.ingest import IntakeError, _compression
    eid = entry["evidence_id"]
    path = case.resolve(entry.get("realpath") or entry.get("path"))
    if path is None or not os.path.isfile(path):
        return None, f"evidence {eid}: the evidence file is missing, so its responses were not checked"
    label = entry.get("path") or str(path)
    rng = entry.get("ts_plausible_range") or {}
    try:
        bounds = (datetime.strptime(rng["from_utc"], "%Y-%m-%dT%H:%M:%SZ"),
                  datetime.strptime(rng["to_utc"], "%Y-%m-%dT%H:%M:%SZ"))
    except (KeyError, TypeError, ValueError):
        bounds = None
    try:
        sides = {}
        for x in entry.get("sidecars") or []:
            sp = case.resolve(x.get("realpath") or x.get("path"))
            if sp is None or not os.path.isfile(sp):
                return None, f"evidence {eid}: its {x['role']} file is missing, so its responses were not checked"
            sides[x["role"]] = (Path(sp).read_bytes(), x.get("path") or str(sp))
        if entry.get("request_sha256") is not None:
            line, problem = _stored_request(con, entry)
            if line is None:
                return None, problem
            lines = [parse_request(line, "--request")]
        elif entry.get("request") is not None:   # an entry that holds the line itself
            lines = [parse_request(entry["request"], "--request")]
        else:
            lines = request_lines(*sides["request"]) if "request" in sides else None
        blocks, hdr_src = None, None
        if "headers" in sides:
            hdr_src = sides["headers"][1]
            blocks = header_blocks(sides["headers"][0], label, hdr_src)
        tz = entry.get("assume_tz") or "UTC"
        ctx = {"evidence_id": eid, "sha256": entry["sha256"], "repeated": entry.get("same_content_as") is not None,
               "snapshot": entry.get("snapshot"), "view": entry.get("view"), "collected": None, "bounds": bounds,
               "tz": None if tz == "UTC" else tz}
        return read_file(Path(path), _compression(Path(path)), label, lines, blocks, hdr_src, ctx), None
    except (R.ReadError, IntakeError) as e:
        why = _clean(str(e).replace(NOTHING, ""), 1000)
        return None, (f"evidence {eid}: the evidence file or a file read with it no longer reads as at intake "
                      f"({why})")
    except (ValueError, OverflowError, RecursionError, OSError, EOFError, zlib.error) as e:
        return None, (f"evidence {eid}: the evidence file or a file read with it no longer reads as at intake "
                      f"({type(e).__name__}: {_clean(e, 1000)})")


def _stored(con, table: str, cols, eid: int, order: str) -> list[dict]:
    sel = ", ".join(f"CAST({c} AS VARCHAR) AS {c}" if c in _JSON_COLS else c for c in cols)
    cur = con.execute(f"SELECT {sel} FROM {table} WHERE evidence_id = ? ORDER BY {order}", [eid])
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def verify_store(con, case, entry: dict) -> list[str]:
    """The checks of 'verify' for one snapshot file: the row counts of the manifest; then the file is read again with
    the request lines and header blocks recorded for it, every stored column of its responses (request, endpoint,
    status, Date header, paging facts, failed or not, byte offsets and SHA-256) and objects compared with what it
    gives now (record_id, the hash and text of the stored record, identity, the values read from it, its times and
    their basis), and the rejected objects likewise. A request line given with --request is read from the store and
    checked against the SHA-256 the manifest records for it. The collection time the analysis uses is the manifest's
    ('evidence annotate' can correct it); the one stored with each response is compared with the collection time the
    manifest records as given at intake (collected_utc_at_intake), and is not checked for an entry without one."""
    eid = entry["evidence_id"]
    problems = check_store(con, [entry])
    if problems and any("has no" in p for p in problems):
        return problems
    bad_hash = con.execute("SELECT count(*) FROM sg_cfg_object WHERE evidence_id = ? "
                           "AND sha256(CAST(raw AS VARCHAR)) <> row_sha256", [eid]).fetchone()[0]
    if bad_hash:
        problems.append(f"evidence {eid}: {bad_hash:,} configuration object(s) fail the check of row_sha256")
    at_intake = entry.get("collected_utc_at_intake")
    if at_intake is not None:
        n = con.execute("SELECT count(*) FROM sg_cfg_response WHERE evidence_id = ? "
                        "AND collected_utc IS DISTINCT FROM ?", [eid, _utc(at_intake)]).fetchone()[0]
        if n:
            problems.append(f"evidence {eid}: {n:,} response(s) differ in collected_utc from the collection time "
                            f"given at intake ({at_intake})")
    got, problem = _reread(con, case, entry)
    if got is None:
        return problems + [problem]
    for table, cols, rows, key, what in (
            ("sg_cfg_response", [c for c in RESPONSE_COLS if c != "collected_utc"], got["responses"],
             "response_index", "response"),
            ("sg_cfg_object", list(OBJECT_COLS), got["objects"], "ordinal", "configuration object")):
        have = _stored(con, table, cols, eid, key)
        if len(have) != len(rows):
            problems.append(f"evidence {eid}: the store has {len(have):,} {what} row(s), the evidence file gives "
                            f"{len(rows):,}")
        bad: dict[str, list] = {}
        for a, b in zip(have, rows):
            for c in cols:
                if not _same(c, a[c], b.get(c)):
                    bad.setdefault(c, []).append(b[key])
        for c, where in bad.items():
            why = ("no longer match the SHA-256 recorded for their bytes" if c == "response_sha256"
                   else f"differ in {c} from what the evidence file gives (with its request lines and headers)")
            problems.append(f"evidence {eid}: {len(where):,} {what}(s) {why} (the first: {what} {where[0]})")
    have = sorted(tuple(r) for r in con.execute(
        "SELECT response_index, json_pointer, kind, reason FROM sg_cfg_reject WHERE evidence_id = ?", [eid]).fetchall())
    want = sorted((x[1], x[2], x[3], x[4]) for x in got["rejects"])
    if have != want:
        problems.append(f"evidence {eid}: the rejected objects in the store ({len(have):,}) differ from those the "
                        f"evidence file gives ({len(want):,})")
    return problems
