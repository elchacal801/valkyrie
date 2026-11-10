"""Intake of Event Webhook evidence (``--source sendgrid-webhook``).

A file holds batches in one of three forms, recognized by its content:

- raw-body: one POST body (a JSON array of event objects), or several one after the other (a receiver that appended
  the bodies of its POSTs). A body is the array's bytes from '[' through ']' and the CR LF directly after it when
  there is one; other white space between bodies belongs to no body. The request headers of each POST come from
  NAME.headers.txt or --headers, one header block per body, in order.
- batch-log: one JSON value per POST, an object with the body (``body``: the body as a JSON string, or
  ``body_b64``: the body bytes in standard base64), ``headers`` (an object, or a list of [name, value] pairs) and
  optionally ``received_utc`` and ``webhook_id``; JSON Lines, values one after the other, or a JSON array of them.
- events-only: event objects (JSON Lines of events, or values one after the other): the bodies were not kept, so
  the signature cannot be checked.

An event object has ``event`` or ``sg_event_id``. A logged POST has ``body`` or ``body_b64``; an object with both
kinds of key (a logger that writes its own ``event`` field, or an event with a custom argument named ``body``) is a
logged POST when it has ``headers`` (an object or a list), ``body_b64``, or a ``body`` that is an array or a string
that starts with '[', and an event otherwise (``_is_post``). The first value that is a body of events, a logged POST
or an event decides the form; up to MAX_LEADING other values can come before it (probes and health checks an
endpoint also saved), and a file without one is refused, naming its first value and what it is. A file holds one
form: a POST body, a logged POST or an event object in a file of another form refuses the file, naming the value
and its line. A body or logged POST that is not one JSON array of event objects is kept as a batch without events,
``not checkable``, with one rejected record that says how many elements and event objects the body holds; an element
of a body of events that cannot be stored is rejected with its JSON pointer and the rest of the file is read.

The signature of each raw-body or batch-log batch is checked at intake with the keys available then: the key in
--public-key-file, then the keys that the configuration snapshots intaken before the file hold for the batch's
webhook (every key in those snapshots when the webhook is not recorded). ``reread`` parses a file again the same way
for ``verify``, without storing anything.
"""

import base64
import binascii
import hashlib
import itertools
import json
import re
from collections import Counter
from pathlib import Path

from valkyrie_ir.sendgrid.webhook import reader as R
from valkyrie_ir.sendgrid.webhook import signature as S
from valkyrie_ir.sendgrid.webhook.store import BATCH_COLS, BATCH_TYPES, DEDUP_KEY, FIELDS, RECEIVED_SQL, derive_sql

SOURCE_TYPE = "sendgrid-webhook"
OPTIONS = ("headers", "webhook_id", "public_key_file")
FORMS = ("raw-body", "batch-log", "events-only")
STATES = ("valid", "invalid", "does not verify", "not checkable", "not checked")
SIGNED_STATES = ("valid", "invalid", "does not verify", "not checked")   # the batch carries a signature that is read
_PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,39}")
MAX_KEY_FILE = 64 * 1024
MAX_EXAMPLES = 20
MAX_LEADING = 20                # values that are no batch and can come before the first batch of a file
MAX_REJECTS = 1_000_000         # rejected records of one file; a file with more is refused
BULK_ROWS = 5000                # batch or reject rows written to the store in one statement
MAX_WEBHOOK_ID = 200
MAX_RECEIVED = 64               # characters kept of a logged POST's received_utc
LATE_AFTER_S = 25 * 3600        # deliveries are retried for up to 24 hours after the event
EVENT_STAGE = (("ordinal", "BIGINT"), ("batch_index", "INTEGER"), ("json_pointer", "VARCHAR"),
               ("event_index", "BIGINT"), ("raw", "VARCHAR"))
NOTHING = "; nothing was stored"
NO_BODIES = "events saved without the POST bodies (JSON Lines of events, or values re-encoded after receipt)"
NOT_EVENTS = "SendGrid posts a JSON array of event objects"
COLUMN_MAP = {
    "ts": "timestamp",
    "event": "event",
    "message_id": "sg_message_id",
    "email": "email",
    "reason": "reason, else response",
    "url": "url",
    "outbound_ip": "ip (on processed, delivered, deferred, bounce and dropped events)",
    "user_agent": "useragent (on open, click, unsubscribe, group_unsubscribe and group_resubscribe events)",
    "category": "category",
    "asm_group_id": "asm_group_id",
    "template_id": "template_id, else sg_template_id",
}


def _err():
    from valkyrie_ir.sendgrid.ingest import IntakeError
    return IntakeError


# ----- options and keys ------------------------------------------------------------------------------------------

def check_options(opts: dict) -> None:
    IntakeError = _err()
    given = [k for k in ("headers", "public_key_file") if opts.get(k)]
    if opts.get("headers") and int(opts.get("_files") or 1) > 1:
        raise IntakeError("--headers names the header file of one batch file; give one file with it (or keep "
                          "NAME.headers.txt next to each file)")
    wid = opts.get("webhook_id")
    if wid is not None and not valid_webhook_id(wid):
        raise IntakeError(f"--webhook-id must be the webhook's id as the settings show it (printable, at most "
                          f"{MAX_WEBHOOK_ID} characters)")
    if "public_key_file" in given:
        read_key_file(Path(opts["public_key_file"]))


def valid_webhook_id(wid) -> bool:
    return isinstance(wid, str) and type(wid) is str and bool(wid.strip()) and len(wid) <= MAX_WEBHOOK_ID \
        and wid.isprintable() and wid == wid.strip()


def read_key_file(path: Path) -> tuple[str, tuple[int, int]]:
    """(fingerprint, key) of a verification key file: base64 DER as the console and the settings give it, white space
    ignored, with or without PEM armor. A malformed key refuses the intake."""
    IntakeError = _err()
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_KEY_FILE + 1)
    except OSError as e:
        raise IntakeError(f"--public-key-file {path}: cannot read ({e})") from None
    if len(data) > MAX_KEY_FILE:
        raise IntakeError(f"--public-key-file {path}: larger than {MAX_KEY_FILE:,} bytes, so not a verification key")
    try:
        text = data.decode("utf-8")
        return S.key_sha256(text), S.load_public_key(text)
    except UnicodeDecodeError:
        raise IntakeError(f"--public-key-file {path}: not UTF-8 text") from None
    except S.MalformedKey as e:
        raise IntakeError(f"--public-key-file {path}: malformed key: {e}{NOTHING}") from None


def _has_config(entries: list[dict]) -> bool:
    return any(e.get("role") == "parsed" and e.get("source_type") == "sendgrid-config" for e in entries)


def snapshot_keys(case, con) -> tuple[list[dict], list[str]]:
    """The verification keys configuration snapshots in the case hold: [{sha256, key, webhook_id, source,
    evidence_id}], one per key and webhook (the first snapshot that holds it, in evidence order), and notes on keys
    that are malformed (skipped)."""
    if not case.has_parsed("sendgrid-config"):
        return [], []
    from valkyrie_ir.sendgrid import config
    return _keys_of(config.event_webhooks(con, case))


def _keys_of(webhooks: list[dict]) -> tuple[list[dict], list[str]]:
    out, notes, seen = [], [], set()
    for r in webhooks:
        text = r.get("public_key")
        if not text:
            continue
        wid = r.get("webhook_id")
        where = (f"configuration snapshot {r.get('snapshot')!s:.80} (evidence {r.get('evidence_id')}), webhook "
                 f"{wid!s:.80}")
        # the same, as the manifest and the intake output show it: the label and the webhook ID are text given at
        # intake or read from the evidence
        shown = (f"configuration snapshot {masked(str(r.get('snapshot')), 80)} (evidence {r.get('evidence_id')}), "
                 f"webhook {masked(str(wid), 80)}")
        try:
            fp, key = S.key_sha256(text), S.load_public_key(text)
        except S.MalformedKey as e:
            notes.append(f"the verification key of {shown} is malformed ({e}) and was not used")
            continue
        if (fp, wid) in seen:
            continue
        seen.add((fp, wid))
        out.append({"sha256": fp, "key": key, "webhook_id": wid, "source": where, "source_shown": shown,
                    "evidence_id": r.get("evidence_id")})
    return out, notes


def masked(s, limit: int | None = None):
    """Text given at intake or read from the evidence as the manifest, the intake output, an error message and the
    audit log hold it: every address as <email> (privacy.mask_evidence_text), cut after masking."""
    from valkyrie_ir.sendgrid import privacy
    return privacy.mask_evidence_text(s, limit=limit)


def ids_sha256(wids) -> str:
    """SHA-256 over the sorted distinct webhook IDs (as a JSON array): what the manifest records of them next to
    their masked text, so that 'verify' can compare the store with it."""
    return hashlib.sha256(json.dumps(sorted(set(wids)), ensure_ascii=True).encode("ascii")).hexdigest()


def signature_gap(b: dict) -> str | None:
    """For a batch that holds events and cannot be checked because its signature is missing or cannot be read: what
    is wrong ('no request headers', 'a signature header missing', 'a malformed signature header', 'a signature
    header that cannot be read'). None for every other batch: one with a signature that is read, a POST without
    events, events saved without their bodies, and a body saved as parsed JSON with both signature headers.
    ``b`` holds the stored batch columns."""
    if b["form"] == "events-only" or b["signature_state"] != "not checkable" or not b["events"]:
        return None
    if b["headers_total"] is None:
        return "no request headers"
    if b["signature_header"] is None or b["ts_header"] is None:
        return "a signature header missing"
    try:
        S.load_signature(b["signature_header"])
    except S.MalformedSignature:
        return "a malformed signature header"
    return "a signature header that cannot be read" if b["body_sha256"] is not None else None


def expected_unsigned(batches: list[dict], has_key) -> list[tuple[dict, str]]:
    """The batches of one file that carry no signature that can be read (``signature_gap``) although one is expected:
    a verification key for the batch's webhook is in the case (``has_key(webhook_id)``), or other batches of the file
    carry signatures. [(batch, what is wrong)]."""
    signed = any(b["signature_state"] in SIGNED_STATES for b in batches)
    out = []
    for b in batches:
        gap = signature_gap(b)
        if gap is not None and (signed or has_key(b["webhook_id"])):
            out.append((b, gap))
    return out



def intake_snapshot_keys(case, con, eid: int) -> tuple[list[dict], list[str]]:
    """The snapshot keys the intake of evidence ``eid`` had, in the order it tried them, and the notes on malformed
    ones: the configuration pack's webhooks (config.event_webhooks) read from the configuration evidence intaken
    before it alone (evidence numbers only grow). A key that later evidence supplies (a signed-key response for a
    webhook of an earlier snapshot, or another key under the same snapshot label) is not one of them. The pack's
    temporary entry table, which that reading rebuilds, is put back as the connection held it."""
    before = [e for e in case.evidence if isinstance(e.get("evidence_id"), int) and e["evidence_id"] < eid]
    if not _has_config(before):
        return [], []
    from types import SimpleNamespace

    from valkyrie_ir.sendgrid import config
    ids = tuple(e["evidence_id"] for e in before if e.get("source_type") == "sendgrid-config"
                and e.get("role") == "parsed")
    cache = case.__dict__.setdefault("_webhook_snapshot_keys", {})
    if cache.get("for") != (id(con), ids):
        had = con.execute("SELECT count(*) FROM duckdb_tables() WHERE temporary AND table_name = 'vk_cfg_entry'"
                          ).fetchone()[0]
        saved = con.execute("SELECT * FROM vk_cfg_entry").fetchall() if had else None
        try:
            keys = _keys_of(config.event_webhooks(con, SimpleNamespace(evidence=before)))
        finally:
            con.execute("DROP TABLE IF EXISTS temp.vk_cfg_entry")
            if saved is not None:
                con.execute("CREATE TEMP TABLE vk_cfg_entry (evidence_id INTEGER, snapshot VARCHAR, view VARCHAR, "
                            "collected_utc TIMESTAMP)")
                if saved:
                    con.executemany("INSERT INTO vk_cfg_entry VALUES (?, ?, ?, ?)", saved)
        cache.clear()
        cache.update({"for": (id(con), ids), "keys": keys})
    return cache["keys"]


def candidate_keys(file_key: dict | None, snaps: list[dict], webhook_id: str | None) -> list[dict]:
    """The keys tried for a batch, in order: the key file, then the snapshot keys of its webhook (of every webhook
    when the batch's webhook is not recorded). Each key once."""
    out, seen = [], set()
    mine = [s for s in snaps if webhook_id is None or s["webhook_id"] == webhook_id]
    for k in ([file_key] if file_key else []) + mine:
        if k["sha256"] not in seen:
            seen.add(k["sha256"])
            out.append(k)
    return out


def no_key_reason(snaps: list[dict], webhook_id: str | None) -> str:
    if snaps and webhook_id is not None:
        return ("no verification key of this batch's webhook in the case (the configuration snapshots hold keys of "
                "other webhooks only): give --public-key-file, or intake a snapshot of the Event Webhook settings "
                "that holds this webhook")
    return ("no verification key in the case: give --public-key-file, or intake a configuration snapshot of the Event "
            "Webhook settings")


def check_signature(b: dict, digest: int | None, keys: list[dict], none_reason: str = "") -> None:
    """Set signature_state, signature_reason, key_* and keys_tried of batch ``b`` (its headers and wire_format are
    set). ``digest``: SHA-256 of the timestamp header followed by the exact body bytes (signature.digest), or None
    when there is no timestamp header or no body bytes; ``none_reason``: why there is no key, when ``keys`` is
    empty."""
    b["keys_tried"] = []
    b["key_sha256"] = b["key_source"] = b["key_webhook_id"] = None

    def state(s: str, why: str) -> None:
        b["signature_state"], b["signature_reason"] = s, why

    if b["form"] == "events-only":
        return state("not checkable", NO_BODIES)
    if b.get("_void"):
        return state("not checkable", b["_void"])
    if b.get("_header_problem"):
        return state("not checkable", b["_header_problem"])
    if not b.get("_has_headers"):
        return state("not checkable", "the logged POST holds no headers, so there is no signature to check"
                     if b["form"] == "batch-log" else
                     "the request headers were not kept (no NAME.headers.txt or --headers), so there is no "
                     "signature to check")
    sig, ts = b.get("signature_header"), b.get("ts_header")
    if sig is None or ts is None:
        missing = [R.NAMES[k] for k, v in ((R.SIGNATURE, sig), (R.TIMESTAMP, ts)) if v is None]
        return state("not checkable", f"the {' and the '.join(missing)} header was not kept (signature "
                                      f"verification was off for the webhook, or the endpoint did not keep it)")
    try:
        rs = S.load_signature(sig)
    except S.MalformedSignature as e:
        return state("not checkable", f"malformed signature header ({e})")
    if b.get("_parsed_body"):
        return state("not checkable", "the body was saved as parsed JSON, not as the bytes received")
    if digest is None:
        return state("not checkable", "the body bytes were not kept")
    if not keys:
        return state("not checked", none_reason or no_key_reason([], None))
    for k in keys:
        b["keys_tried"].append(k["sha256"])
        if S.verify_digest(k["key"], rs, digest):
            b["key_sha256"], b["key_source"], b["key_webhook_id"] = k["sha256"], k["source"], k.get("webhook_id")
            return state("valid", "the signature verifies with the key from " + k["source"])
    if b.get("wire_format"):
        return state("invalid", f"none of the {len(keys)} key(s) tried verifies it, although the body has the form "
                                f"SendGrid signs: the body or the timestamp differs from what was signed, another "
                                f"key signed it (a rotated key, another webhook), or SendGrid did not send it")
    return state("does not verify", f"none of the {len(keys)} key(s) tried verifies it, and the body is not in the "
                                    f"form SendGrid signs: it was probably re-encoded after receipt, so these are "
                                    f"not the bytes SendGrid signed")


# ----- staging ---------------------------------------------------------------------------------------------------

class _Stage:
    """Staged events as lines of fields joined with U+0001 (ordinal, batch, JSON pointer, place in the batch,
    canonical JSON), read back by DuckDB in one statement. Canonical JSON escapes control characters, so no field
    holds U+0001 or a line break. The events of the batch being read can be taken back (a body that turns out not to
    be an array of event objects)."""

    def __init__(self, path: Path):
        self.path, self.max_line, self.rows = path, 0, 0
        self.f = open(path, "wb")
        self._mark = (0, 0, 0)

    def begin(self, batch_index: int) -> None:
        self._mark = (self.f.tell(), self.rows, self.max_line)

    def add(self, ordinal: int, batch_index: int, pointer: str, index: int, data: bytes) -> None:
        line = b"%d\x01%d\x01%b\x01%d\x01%b\n" % (ordinal, batch_index, pointer.encode("ascii"), index, data)
        self.max_line = max(self.max_line, len(line))
        self.f.write(line)
        self.rows += 1

    def rollback(self) -> None:
        at, self.rows, self.max_line = self._mark
        self.f.seek(at)
        self.f.truncate()

    def close(self) -> None:
        self.f.close()

    def remove(self) -> None:
        if not self.f.closed:
            self.f.close()
        self.path.unlink(missing_ok=True)


class Digests:
    """What 'verify' keeps of the events a file gives now: per batch, how many and a SHA-256 over the number, place
    and SHA-256 of each, in order (``line``)."""

    def __init__(self):
        self.batches: dict[int, list] = {}
        self._cur = None

    @staticmethod
    def line(ordinal: int, pointer: str, index: int, row_sha256: str) -> bytes:
        return f"{ordinal}\x01{pointer}\x01{index}\x01{row_sha256}\n".encode("ascii")

    def begin(self, batch_index: int) -> None:
        self._cur = batch_index

    def add(self, ordinal: int, batch_index: int, pointer: str, index: int, data: bytes) -> None:
        d = self.batches.get(batch_index)
        if d is None:
            d = self.batches[batch_index] = [0, hashlib.sha256()]
        d[0] += 1
        d[1].update(self.line(ordinal, pointer, index, hashlib.sha256(data).hexdigest()))

    def rollback(self) -> None:
        self.batches.pop(self._cur, None)

    def result(self) -> dict[int, tuple[int, str]]:
        return {i: (n, h.hexdigest()) for i, (n, h) in self.batches.items()}


# ----- parsing ---------------------------------------------------------------------------------------------------

def _is_event(v) -> bool:
    return isinstance(v, dict) and ("event" in v or "sg_event_id" in v)


def _is_post(v) -> bool:
    """A logged POST: an object with 'body' or 'body_b64'. One that also has 'event' or 'sg_event_id' (a logger's own
    field) is a logged POST when it has 'headers' as an object or a list, 'body_b64', or a 'body' that is an array or
    a string starting with '['; else it is an event with a custom argument named 'body'."""
    if not isinstance(v, dict) or not ("body" in v or "body_b64" in v):
        return False
    if not _is_event(v) or "body_b64" in v or isinstance(v.get("headers"), (dict, list)):
        return True
    body = v.get("body")
    return isinstance(body, list) or (type(body) is str and body.lstrip(" \t\r\n\ufeff")[:1] == "[")


def _is_bare_event(v) -> bool:
    """An event object that stands for itself (not a logged POST)."""
    return _is_event(v) and not _is_post(v)


WHAT = {"raw-body": "POST bodies (JSON arrays of event objects)", "batch-log": "logged POSTs",
        "events-only": "event objects without their bodies"}


def _signed_utc(ts: str | None):
    """The timestamp header as a time, when it is 10 ASCII digits (Unix seconds); else None."""
    if ts is None or len(ts) != 10 or not ts.isascii() or not ts.isdigit():
        return None
    from datetime import datetime, timezone
    return datetime.fromtimestamp(int(ts), timezone.utc).replace(tzinfo=None)


def _hint(v) -> str:
    """What a value that is no batch looks like, by its key names only (never a value)."""
    if not isinstance(v, dict):
        return ""
    if "stats" in v and "date" in v:
        return " with 'date' and 'stats': a Stats API response (intake it with --source sendgrid-stats-json)"
    if "messages" in v or ("sg_message_id" in v and "events" in v):
        return " of an Email Logs response (intake it with --source sendgrid-email-logs)"
    if "errors" in v:
        return " with 'errors': an API error body"
    if not v:
        return " without keys"
    # Only names that are plain identifiers and do not read as data are shown: a key name is text of the file.
    from valkyrie_ir.sendgrid import privacy
    plain = [k for k in sorted(v) if _PLAIN_KEY.fullmatch(k) and not privacy.key_data_reason(k)]
    other = len(v) - len(plain)
    shown = ", ".join(plain[:8]) + (", ..." if len(plain) > 8 else "")
    if not plain:
        return f" with {other:,} key(s) whose names are not shown (they are not plain names)"
    return f" with the keys {shown}" + (f" and {other:,} key(s) whose names are not shown (they are not plain "
                                        f"names)" if other else "")


class _Parser:
    """Reads the batches of one file from stream ``r``: the batch rows (``batches``, dicts of BATCH_COLS and a few
    working keys that start with '_'), the rejected records (``rejects``: [evidence, batch, pointer, reason]) and,
    through ``sink``, the events."""

    def __init__(self, r: "R.Stream", eid: int, sink, label, blocks, webhook_id, file_key, snaps):
        self.r, self.eid, self.sink, self.label = r, eid, sink, label
        self.blocks, self.webhook_id, self.file_key, self.snaps = blocks, webhook_id, file_key, snaps
        self.form: str | None = None
        self.batches: list[dict] = []
        self.rejects: list[list] = []
        self.pending: list[dict] = []      # values read before the form is known
        self.n = 0                         # top-level values (logged POSTs, in a batch log) read so far
        self.ordinal = 0
        self.unreadable_webhook_ids = 0
        self.void_events = 0               # event objects in bodies that are not arrays of event objects (not read)
        self.line = 1                      # the line of the top-level value (or logged POST of an array) being read
        self._wire = self._sorted = True

    # -- the file --

    def run(self) -> "_Parser":
        r = self.r
        IntakeError = _err()
        if not r.skip_ws():
            raise IntakeError(f"{self.label}: the file is empty or holds only white space, so it holds no Event "
                              f"Webhook batch{NOTHING}")
        if r.buf[r.pos] == "<":
            raise IntakeError(f"{self.label}: the file is an HTML or XML page, not an Event Webhook batch{NOTHING}")
        while r.skip_ws():
            c = r.buf[r.pos]
            if self.form == "batch-log":
                self._log_value(c)
            elif self.form == "events-only":
                self._event_value(c)
            elif c == "[":
                self._array()
            else:
                self._other_value()
            if self.form is None and len(self.pending) > MAX_LEADING:
                break
        if self.form is None:
            p = self.pending[0]
            raise IntakeError(
                f"{self.label}: the file holds no Event Webhook batch in its first {len(self.pending):,} value(s): "
                f"the first is {p['why']}{p['hint']}. A batch file holds POST bodies (JSON arrays of event objects, "
                f"with 'event' or 'sg_event_id'), logged POSTs (objects with 'body' or 'body_b64') or event "
                f"objects{NOTHING}")
        if self.form == "events-only":
            b = self._batch(1, "events-only", 0, r.file_bytes, r.file_sha256.hexdigest())
            b["events"], b["events_rejected"] = self.ordinal, len(self.rejects)
            check_signature(b, None, [])
            self.batches.append(b)
        if self.form == "raw-body" and self.blocks is not None and len(self.blocks) != len(self.batches):
            raise IntakeError(
                f"{self.label}: the header file holds {len(self.blocks):,} header block(s) and the file "
                f"{len(self.batches):,} POST bodies{NOTHING}. A header file holds one block per body, in the same "
                f"order.")
        if self.form != "raw-body" and self.blocks is not None:
            raise IntakeError(
                f"{self.label}: a header file (NAME.headers.txt or --headers) holds the request headers of POST "
                f"bodies saved as received; this file holds "
                + ("logged POSTs, each with its own 'headers'" if self.form == "batch-log" else
                   "events without their bodies, whose signature cannot be checked") + NOTHING)
        if self.form == "events-only" and self.file_key is not None:
            raise IntakeError(
                f"{self.label}: --public-key-file gives the key that the signatures of POST bodies are checked "
                f"with; this file holds events without their bodies, whose signature cannot be checked. Intake it "
                f"without --public-key-file{NOTHING}")
        if not self.ordinal and not self.rejects:
            raise IntakeError(f"{self.label}: the file holds no Event Webhook event{NOTHING}")
        return self

    def _mixed(self, i: int, what: str) -> None:
        """Refuse a file that holds a value of another form than the one its first batch decided."""
        raise _err()(f"{self.label}: value {i:,} (line {self.line:,}) is {what}, in a file of {WHAT[self.form]}. A "
                     f"batch file holds POST bodies, logged POSTs or event objects, not a mix: reading it in one "
                     f"form would leave the events of the other out. Split the file by form and intake each part"
                     f"{NOTHING}")

    def _reject(self, batch_index: int, pointer: str, reason: str) -> None:
        if len(self.rejects) >= MAX_REJECTS:
            first = self.rejects[0]
            raise _err()(f"{self.label}: more than {MAX_REJECTS:,} records of the file cannot be stored (the first: "
                         f"{first[2]}, {first[3]}), so it is not read as Event Webhook batches{NOTHING}")
        self.rejects.append([self.eid, batch_index, pointer, reason])

    def _read(self, what: str):
        """(value, its text, False), or (None, None, True) for a value nested too deeply to decode."""
        try:
            v, text = self.r.decode(what)
            return v, text, False
        except R.TooDeep:
            self.r.skip_value(what)
            return None, None, True

    def _span(self, what: str):
        """Read the value at the current position: (value, text, too deep, byte start, byte length, SHA-256)."""
        r = self.r
        start = r.tell()
        self.line = r.line_no()
        h = hashlib.sha256()
        r.sinks.append(h)
        try:
            v, text, deep = self._read(what)
            length = r.tell() - start
        finally:
            r.sinks.remove(h)
        return v, text, deep, start, length, h.hexdigest()

    def _batch(self, i: int, form: str, start: int, length: int, sha: str, block: dict | None = None) -> dict:
        b = {c: None for c in BATCH_COLS}
        b.update(evidence_id=self.eid, batch_index=i, form=form, byte_start=start, byte_length=length,
                 value_sha256=sha, webhook_id=self.webhook_id, events=0, events_rejected=0)
        self._headers(b, block)
        return b

    @staticmethod
    def _headers(b: dict, block: dict | None) -> None:
        b["_has_headers"] = block is not None
        if block is None:
            return
        k = block["kept"]
        b.update(ts_header=k.get(R.TIMESTAMP), signature_header=k.get(R.SIGNATURE),
                 content_type=k.get(R.CONTENT_TYPE), user_agent=k.get(R.USER_AGENT),
                 header_names=list(block["names"]), headers_total=block["total"],
                 had_authorization=block["authorization"], signed_utc=_signed_utc(k.get(R.TIMESTAMP)))
        b["_header_problem"] = block["problem"]

    def _keys(self, b: dict) -> tuple[list[dict], str]:
        keys = candidate_keys(self.file_key, self.snaps, b["webhook_id"])
        return keys, ("" if keys else no_key_reason(self.snaps, b["webhook_id"]))

    def _block(self, i: int) -> dict | None:
        if self.blocks is None or i > len(self.blocks):
            return None
        return self.blocks[i - 1]

    def _decide(self, form: str) -> None:
        """The form is known: the values read before it become batches without events (raw-body, batch-log) or
        rejected records (events-only)."""
        self.form = form
        for i, p in enumerate(self.pending, 1):
            if form == "events-only":
                self._reject(1, f"#{i}", f"{p['why']}, not an event object")
                continue
            b = self._batch(i, form, p["start"], p["length"], p["sha256"],
                            self._block(i) if form == "raw-body" else None)
            if form == "raw-body":
                b["body_bytes"], b["body_sha256"], b["wire_format"] = p["length"], p["sha256"], False
                self._void(b, f"#{i}", f"not a JSON array of event objects ({p['why']}); {NOT_EVENTS}")
            else:
                self._void(b, f"#{i}", f"not a logged POST ({p['why']}): a logged POST is an object with 'body' or "
                                       f"'body_b64'")
        self.pending = []

    def _void(self, b: dict, pointer: str, why: str) -> None:
        """Close batch ``b`` as one without events: not checkable, with one rejected record at ``pointer``."""
        b["_void"] = why
        b["events"], b["events_rejected"] = 0, 1
        self._reject(b["batch_index"], pointer, why)
        check_signature(b, None, [])
        self.batches.append(b)

    def _pend(self, why: str, hint: str, start: int, length: int, sha: str) -> None:
        self.pending.append({"why": why, "hint": hint, "start": start, "length": length, "sha256": sha})

    # -- events --

    def _event(self, batch_index: int, pointer: str, index: int, v, deep: bool) -> None:
        if deep:
            return self._reject(batch_index, pointer, R.TOO_DEEP)
        if not isinstance(v, dict):
            return self._reject(batch_index, pointer, f"{R.kind_of(v)}, not an event object")
        if not _is_event(v):
            return self._reject(batch_index, pointer, "an object without 'event' or 'sg_event_id'")
        raw, why = R.stored(v)
        if raw is None:
            return self._reject(batch_index, pointer, why)
        data = raw.encode("utf-8")
        if len(data) > R.MAX_EVENT_BYTES:
            return self._reject(batch_index, pointer, f"larger than {R.MAX_EVENT_BYTES:,} bytes in canonical JSON")
        self.ordinal += 1
        self.sink.add(self.ordinal, batch_index, pointer, index, data)

    def _elements(self, r: "R.Stream", what: str, spans: bool = False):
        """The elements of the JSON array at the current position of ``r``, one by one: (index from 0, value, too
        deep, its first character, and with ``spans`` the byte start, byte length and SHA-256 of its bytes, else
        three times None). The array is never held whole. ``_wire`` says whether what was read so far is written as
        SendGrid writes a body (no white space but the CR LF after each comma, every element an object without white
        space outside its strings), ``_sorted`` whether every object gives its keys in sorted order."""
        self._wire = self._sorted = True
        r.pos += 1
        at = r.tell()
        if not r.skip_ws():
            raise R.ReadError(f"{r.label}: {what} is cut: the file ends inside it")
        if r.tell() != at:
            self._wire = False
        if r.buf[r.pos] == "]":
            r.pos += 1
            return
        k = 0
        while True:
            opened = r.buf[r.pos]
            start = length = sha = None
            if spans:
                start, h = r.tell(), hashlib.sha256()
                self.line = r.line_no()
                r.sinks.append(h)
            try:
                try:
                    v, text = r.decode(f"element {k:,} of {what}")
                    deep = False
                except R.TooDeep:
                    r.skip_value(f"element {k:,} of {what}")
                    v, text, deep = None, None, True
                if spans:
                    length, sha = r.tell() - start, h.hexdigest()
            finally:
                if spans:
                    r.sinks.remove(h)
            if deep or not isinstance(v, dict):
                self._wire = False
            else:
                if self._wire and R.spaced(text):
                    self._wire = False
                if self._sorted and list(v) != sorted(v):
                    self._sorted = False
            yield k, v, deep, opened, start, length, sha
            at = r.tell()
            if not r.skip_ws():
                raise R.ReadError(f"{r.label}: {what} is cut: the file ends inside it")
            if r.tell() != at:
                self._wire = False
            c = r.buf[r.pos]
            r.pos += 1
            if c == "]":
                return
            if c != ",":
                raise R.ReadError(f"{r.label}: {what} is not valid JSON after element {k:,}")
            if not r.take("\r\n"):
                self._wire = False
            at = r.tell()
            if not r.skip_ws():
                raise R.ReadError(f"{r.label}: {what} is cut: the file ends inside it")
            if r.tell() != at:
                self._wire = False
            k += 1

    def _body_events(self, b: dict, elements, prefix: str, void: str | None) -> str | None:
        """Stage the events of one body. Returns why the body is not an array of event objects (None when it is
        one); its events are then taken back."""
        i = b["batch_index"]
        self.sink.begin(i)
        ordinal, rejects, seen, objects = self.ordinal, len(self.rejects), 0, 0
        b["events"] = b["events_rejected"] = 0
        for k, v, deep, opened, *_span in elements:
            seen += 1
            objects += _is_event(v)
            if void is not None:
                continue   # read on to the end of the array
            if (deep and opened != "{") or (not deep and not isinstance(v, dict)):
                kind = "a JSON array nested too deeply to read" if deep else R.kind_of(v)
                void = f"element {k:,} is {kind}"
                continue
            self._event(i, f"{prefix}/{k}", k, v, deep)
        if void is None and not seen:
            void = "an empty JSON array"
        if void is not None:
            self.sink.rollback()
            self.ordinal = ordinal
            del self.rejects[rejects:]
            if objects:
                self.void_events += objects
                void += (f"; of its {seen:,} element(s) {objects:,} are event objects, and none of them is "
                         f"stored")
            return void
        b["events"], b["events_rejected"] = self.ordinal - ordinal, len(self.rejects) - rejects
        return None

    # -- raw bodies --

    def _array(self) -> None:
        """A top-level JSON array in a file that is not known to be a batch log: a POST body, or (first in the file)
        a JSON array of logged POSTs."""
        r = self.r
        i = self.n + 1
        block = self._block(i)
        ts = block["kept"].get(R.TIMESTAMP) if block else None
        start = r.tell()
        line = r.line_no()
        hb, hs = hashlib.sha256(), (S.hasher(ts) if ts is not None else None)
        sinks = [hb] + ([hs] if hs is not None else [])
        r.sinks += sinks
        try:
            it = self._elements(r, f"value {i:,} (a JSON array)", spans=self.form is None)
            first = next(it, None)
            if self.form is None and first is not None and _is_post(first[1]):
                for h in sinks:
                    r.sinks.remove(h)
                sinks = []
                self._decide("batch-log")
                self._log_array(first, it)
                return
            if self.form == "raw-body" and first is not None and _is_post(first[1]):
                self.line = line
                self._mixed(i, "a JSON array of logged POSTs (objects with 'body' or 'body_b64')")
            void = None
            if self.form is None and first is not None and not _is_event(first[1]):
                v, deep = first[1], first[2]
                void = "its first element is " + ("nested too deeply to read" if deep else R.kind_of(v)
                                                  + (" without 'event' or 'sg_event_id'"
                                                     if isinstance(v, dict) else ""))
            elif self.form is None and first is not None:
                self._decide("raw-body")
            self.n = i
            b = self._batch(i, "raw-body", start, 0, "", block)
            void = self._body_events(b, itertools.chain([first] if first is not None else [], it), f"#{i}", void)
            crlf = r.take("\r\n")
            length = r.tell() - start
        finally:
            for h in sinks:
                r.sinks.remove(h)
        sha = hb.hexdigest()
        if self.form is None:   # not a body of events, and the form is not known yet
            hint = _hint(first[1]) if first is not None and isinstance(first[1], dict) else ""
            return self._pend(f"a JSON array ({void})", hint, start, length, sha)
        b.update(byte_length=length, value_sha256=sha, body_bytes=length, body_sha256=sha,
                 wire_format=bool(void is None and self._wire and crlf), sorted_keys=self._sorted if void is None
                 else None)
        if void is not None:
            return self._void(b, f"#{i}", f"not a JSON array of event objects ({void}); {NOT_EVENTS}")
        keys, none = self._keys(b)
        check_signature(b, S.digest_of(hs) if hs is not None else None, keys, none)
        self.batches.append(b)

    def _other_value(self) -> None:
        """A top-level value that is not an array, in a file that is not known to be a batch log or events-only."""
        i = self.n + 1
        v, _text, deep, start, length, sha = self._span(f"value {i:,}")
        self.n = i
        if self.form is None and not deep:
            if _is_post(v):
                self._decide("batch-log")
                return self._post(i, v, deep, start, length, sha)
            if _is_event(v):
                self._decide("events-only")
                return self._event(1, f"#{i}", i - 1, v, deep)
        if self.form is not None and not deep and (_is_post(v) or _is_event(v)):
            self._mixed(i, "a logged POST (an object with 'body' or 'body_b64')" if _is_post(v) else
                        "an event object without its POST body")
        why = "a JSON value nested too deeply to read" if deep else R.kind_of(v)
        if self.form is None:
            return self._pend(why, _hint(v), start, length, sha)
        b = self._batch(i, "raw-body", start, length, sha, self._block(i))
        b["body_bytes"], b["body_sha256"], b["wire_format"] = length, sha, False
        self._void(b, f"#{i}", f"not a JSON array of event objects ({why}); {NOT_EVENTS}")

    # -- events without their bodies --

    def _event_value(self, c: str) -> None:
        i = self.n = self.n + 1
        self.line = self.r.line_no()
        if c == "[":
            first = self.r.peek_first(f"value {i:,}")
            if _is_post(first) or _is_event(first):
                self._mixed(i, "a JSON array of logged POSTs" if _is_post(first) else
                            "a JSON array of event objects (a POST body)")
            self.r.skip_value(f"value {i:,}")
            return self._reject(1, f"#{i}", "a JSON array, not an event object")
        v, _text, deep = self._read(f"value {i:,}")
        if not deep and _is_post(v):
            self._mixed(i, "a logged POST (an object with 'body' or 'body_b64')")
        self._event(1, f"#{i}", i - 1, v, deep)

    # -- logged POSTs --

    def _log_value(self, c: str) -> None:
        if c == "[":
            it = self._elements(self.r, f"value {self.n + 1:,} (a JSON array of logged POSTs)", spans=True)
            first = next(it, None)
            if first is not None:
                self._log_array(first, it)
            return
        i = self.n = self.n + 1
        v, _text, deep, start, length, sha = self._span(f"logged POST {i:,}")
        self._post(i, v, deep, start, length, sha)

    def _log_array(self, first, it) -> None:
        """The elements of a JSON array of logged POSTs: each is one logged POST, at the place of its bytes."""
        for _k, v, deep, _opened, start, length, sha in itertools.chain([first], it):
            i = self.n = self.n + 1
            self._post(i, v, deep, start, length, sha)

    def _post(self, i: int, v, deep: bool, start: int, length: int, sha: str) -> None:
        b = self._batch(i, "batch-log", start, length, sha)
        if deep:
            return self._void(b, f"#{i}", "not a logged POST (nested too deeply to read)")
        if _is_event(v) and not _is_post(v):
            self._mixed(i, "an event object without its POST body")
        if not _is_post(v):
            return self._void(b, f"#{i}", f"not a logged POST ({R.kind_of(v)}"
                                          + (" without 'body' or 'body_b64'" if isinstance(v, dict) else "")
                                          + "): a logged POST is an object with 'body' or 'body_b64'")
        rep = getattr(v, "repeated", {})
        twice = sorted(k for k in ("body", "body_b64", "headers", "webhook_id", "received_utc") if k in rep)
        if twice:
            return self._void(b, f"#{i}", f"the logged POST gives {', '.join(repr(k) for k in twice)} twice")
        own = v.get("webhook_id")
        if own is not None:
            if valid_webhook_id(own):
                if self.webhook_id is not None and own != self.webhook_id:
                    raise _err()(f"{self.label}: logged POST {i:,} names another webhook than --webhook-id; give "
                                 f"--webhook-id only for a file whose POSTs all came to that webhook{NOTHING}")
                b["webhook_id"] = own
            else:
                self.unreadable_webhook_ids += 1
        rec = v.get("received_utc")
        if isinstance(rec, str) and type(rec) is str and rec.strip():
            b["received_raw"] = R.clean(R.utf8(rec.strip()), MAX_RECEIVED)
        self._headers(b, R.headers_of(v.get("headers")))
        ptr = f"#{i}/body"
        if "body" in v and "body_b64" in v:
            return self._void(b, ptr, "the logged POST gives both 'body' and 'body_b64'")
        body = v["body"] if "body" in v else v["body_b64"]
        if "body_b64" in v:
            try:
                if type(body) is not str:
                    raise ValueError
                data = base64.b64decode(body.encode("ascii"), validate=True)
            except (binascii.Error, ValueError, UnicodeEncodeError):
                return self._void(b, ptr, "'body_b64' is not a string of standard base64")
        elif isinstance(body, list):
            return self._parsed_body(b, ptr, body)
        elif type(body) is str:
            try:
                data = body.encode("utf-8")
            except UnicodeEncodeError:
                return self._void(b, ptr, "'body' holds an unpaired surrogate escape, so its bytes are not known")
        else:
            return self._void(b, ptr, f"'body' is {R.kind_of(body)}, not the body as a JSON string")
        b["body_bytes"], b["body_sha256"] = len(data), hashlib.sha256(data).hexdigest()
        sub = R.Stream(iter([data]), f"{self.label}: the body of logged POST {i:,}")
        void, tail_ok = None, False
        self.sink.begin(i)
        ordinal, rejects = self.ordinal, len(self.rejects)
        try:
            if not sub.skip_ws():
                void = "its body is empty"
            elif sub.buf[sub.pos] != "[":
                bv, _t, bdeep = self._read_from(sub)
                void = "its body is " + ("nested too deeply to read" if bdeep else R.kind_of(bv))
            else:
                lead = sub.tell() == 0 and not sub.bom
                void = self._body_events(b, self._elements(sub, "the array"), ptr, None)
                crlf = sub.take("\r\n")
                tail_ok = crlf and sub.tell() == len(data)
                if sub.skip_ws():
                    void = "text follows the array of its body"
                b["wire_format"] = bool(void is None and lead and self._wire and tail_ok)
                b["sorted_keys"] = self._sorted if void is None else None
        except R.ReadError:
            void = "its body is not valid JSON in UTF-8"
        if void is not None:
            # what was staged before the body was found not to be one array of event objects is taken back
            self.sink.rollback()
            self.ordinal = ordinal
            del self.rejects[rejects:]
            b["wire_format"], b["sorted_keys"] = False, None
            return self._void(b, ptr, f"not one JSON array of event objects ({void}); {NOT_EVENTS}")
        keys, none = self._keys(b)
        ts = b["ts_header"]
        check_signature(b, S.digest(ts, data) if ts is not None else None, keys, none)
        self.batches.append(b)

    def _read_from(self, sub: "R.Stream"):
        try:
            v, text = sub.decode("the body")
            return v, text, False
        except R.TooDeep:
            return None, None, True

    def _parsed_body(self, b: dict, ptr: str, body: list) -> None:
        """A logged POST whose ``body`` is a JSON array, not a string: the events are read, and the bytes SendGrid
        signed are not kept."""
        b["_parsed_body"] = True
        elements = ((k, x, False, "{" if isinstance(x, dict) else "[", None, None, None)
                    for k, x in enumerate(body))
        void = self._body_events(b, elements, ptr, None)
        b["wire_format"] = False
        if void is not None:
            return self._void(b, ptr, f"not one JSON array of event objects ({void}); {NOT_EVENTS}")
        check_signature(b, None, [])
        self.batches.append(b)


def parse(chunk_iter, eid: int, sink, label, blocks, webhook_id, file_key, snaps) -> _Parser:
    """Parse the batches of a file. Raises IntakeError for a file that is not Event Webhook evidence."""
    IntakeError = _err()
    try:
        try:
            return _Parser(R.Stream(chunk_iter, str(label)), eid, sink, label, blocks, webhook_id, file_key,
                           snaps).run()
        except R.ReadError as e:
            raise IntakeError(f"{e}{NOTHING}") from None
        except OSError as e:
            raise IntakeError(f"{label}: cannot read ({e}){NOTHING}") from None
    finally:
        close = getattr(chunk_iter, "close", None)
        if close is not None:
            close()


# ----- the files read with a batch file --------------------------------------------------------------------------

def chunks(path: Path, comp: str, label):
    from valkyrie_ir.sendgrid.ingest import _file_chunks, _gzip_chunks
    return _gzip_chunks(path, label) if comp == "gzip" else _file_chunks(path)


def _key_record(case, path: Path, main: Path) -> tuple[dict, dict]:
    """(manifest record, key) of --public-key-file, which must lie next to the batch file or in an evidence folder
    of the case, like any file read with evidence."""
    from valkyrie_ir.sendgrid.ingest import read_sidecar
    rec, data = read_sidecar(case, main, "verification key", str(path))
    try:
        text = data.decode("utf-8")
        fp, key = S.key_sha256(text), S.load_public_key(text)
    except (UnicodeDecodeError, S.MalformedKey) as e:
        raise _err()(f"--public-key-file {path}: not a verification key ({e}){NOTHING}") from None
    return rec, {"sha256": fp, "key": key, "webhook_id": None, "source": f"--public-key-file {rec['path']}"}


def _sidecars(case, path: Path, opts: dict) -> tuple[list[dict], list | None, dict | None]:
    """The files read with ``path``: (manifest records, header blocks or None, the key of --public-key-file or
    None)."""
    from valkyrie_ir.sendgrid.ingest import read_sidecar
    records, blocks, file_key = [], None, None
    got = read_sidecar(case, path, "headers", opts.get("headers"), (".headers.txt",))
    if got is not None:
        rec, data = got
        records.append(rec)
        blocks = R.header_blocks(data, rec.get("path") or "the header file")
    if opts.get("public_key_file"):
        rec, file_key = _key_record(case, Path(opts["public_key_file"]), path)
        records.append(rec)
    return records, blocks, file_key


def record_id_sql(sha: str, eid: int, repeated: bool, ordinal: str = "ordinal") -> str:
    """The record_id of an event: SHA-256 of the file's SHA-256 and the event number; for a repeated observation (a
    file whose content is already in the case) of the evidence number too, so its records have IDs of their own."""
    head = f"{sha}:{int(eid)}:" if repeated else f"{sha}:"
    return f"sha256('{head}' || CAST({ordinal} AS VARCHAR))"


def _ts(dt) -> str:
    return f"{dt:%Y-%m-%d %H:%M:%S}"


def event_select(eid: int, sha: str, repeated: bool, bounds, src: str, tz: str, fmt: str | None) -> str:
    """The rows of sg_webhook_event for the staged events ``src`` (ordinal, batch_index, json_pointer, event_index,
    raw), in table order."""
    # The staged columns pass through the derivation: no join, so the events are never held twice.
    d = derive_sql(src, _ts(bounds[0]), _ts(bounds[1]), tz, fmt, keep=("batch_index", "json_pointer", "event_index",
                                                                       "raw"))
    return (f"SELECT {int(eid)} AS evidence_id, d.ordinal, {record_id_sql(sha, eid, repeated, 'd.ordinal')} AS "
            f"record_id, sha256(CAST(d.raw AS VARCHAR)) AS row_sha256, d.batch_index, d.json_pointer, d.event_index, "
            f"{', '.join('d.' + c for c in FIELDS)}, d.raw "
            f"FROM ({d}) d")


def bulk_insert(con, table: str, cols: list[str], types: dict, rows: list[list]) -> None:
    """Rows from Python lists, bound as one JSON parameter per column, BULK_ROWS rows at a time."""
    if not rows:
        return
    sel = ", ".join(f"unnest(from_json(?, '[\"{types.get(c, 'VARCHAR')}\"]')) AS {c}"
                    if not types.get(c, "").endswith("[]") else
                    f"unnest(from_json(?, '[[\"{types[c][:-2]}\"]]')) AS {c}" for c in cols)
    for at in range(0, len(rows), BULK_ROWS):
        part = rows[at:at + BULK_ROWS]
        con.execute(f"INSERT INTO {table} ({', '.join(cols)}) SELECT {sel}",
                    [json.dumps([r[i] for r in part], ensure_ascii=True, default=str) for i in range(len(cols))])


def ingest(case, con, path, comp, stats, entry, opts, label) -> dict:
    from valkyrie_ir.sendgrid.ingest import check_ts_format, check_tz, plausible_range
    IntakeError = _err()
    eid, sha = entry["evidence_id"], entry["sha256"]
    repeated = entry.get("same_content_as") is not None
    bounds = plausible_range()
    tz = check_tz(con, opts.get("assume_tz") or "UTC")
    fmt = check_ts_format(con, opts.get("ts_format"))
    try:
        sidecars, blocks, file_key = _sidecars(case, Path(path), opts)
    except R.ReadError as e:
        raise IntakeError(f"{e}{NOTHING}") from None
    snaps, key_notes = intake_snapshot_keys(case, con, eid)
    work = Path(opts["_work_dir"])
    work.mkdir(parents=True, exist_ok=True)
    stage = _Stage(case.guard_output(work / f"webhook-{eid}-events.csv"))
    try:
        p = parse(chunks(Path(path), comp, label), eid, stage, label, blocks, opts.get("webhook_id"), file_key, snaps)
        stage.close()
        _load(con, eid, sha, repeated, bounds, stage, p, tz, fmt, label)
    finally:
        stage.remove()
    return _manifest(con, eid, p, sidecars, blocks, file_key, snaps, key_notes, bounds, tz, fmt,
                     opts.get("webhook_id"))


def _load(con, eid, sha, repeated, bounds, stage, p: "_Parser", tz: str, fmt: str | None, label) -> None:
    from valkyrie_ir.sendgrid.activity_json import _read_csv_sql
    from valkyrie_ir.sendgrid.ingest import _delete_rows
    src = ("SELECT ordinal, batch_index, json_pointer, event_index, CAST(raw AS JSON) AS raw FROM "
           + _read_csv_sql(stage.path, EVENT_STAGE, stage.max_line))
    rows = [[b.get(c) for c in BATCH_COLS] for b in p.batches]
    con.execute("BEGIN TRANSACTION")
    try:
        if stage.rows:
            con.execute(f"INSERT INTO sg_webhook_event {event_select(eid, sha, repeated, bounds, src, tz, fmt)}")
        bulk_insert(con, "sg_webhook_batch", BATCH_COLS, BATCH_TYPES, rows)
        con.execute(f"""UPDATE sg_webhook_batch b SET first_event_utc = x.lo, last_event_utc = x.hi
                        FROM (SELECT batch_index, min(ts_utc) AS lo, max(ts_utc) AS hi FROM sg_webhook_event
                              WHERE evidence_id = {int(eid)} GROUP BY 1) x
                        WHERE b.evidence_id = {int(eid)} AND b.batch_index = x.batch_index""")
        con.execute(f"UPDATE sg_webhook_batch SET received_utc = {RECEIVED_SQL.format(c='received_raw')} "
                    f"WHERE evidence_id = {int(eid)} AND received_raw IS NOT NULL")
        if p.rejects:
            bulk_insert(con, "sg_webhook_reject", ["evidence_id", "batch_index", "json_pointer", "reason"],
                        {"evidence_id": "INTEGER", "batch_index": "INTEGER"}, p.rejects)
        n_e, n_b, n_r = con.execute("""SELECT (SELECT count(*) FROM sg_webhook_event WHERE evidence_id = ?),
                                              (SELECT count(*) FROM sg_webhook_batch WHERE evidence_id = ?),
                                              (SELECT count(*) FROM sg_webhook_reject WHERE evidence_id = ?)""",
                                    [eid, eid, eid]).fetchone()
        # The manifest's counts come from the parser: the store must hold every record it read.
        if (n_e, n_b, n_r) != (p.ordinal, len(p.batches), len(p.rejects)) or stage.rows != p.ordinal:
            raise _err()(f"{label}: {p.ordinal:,} event(s), {len(p.batches):,} batch(es) and {len(p.rejects):,} "
                         f"rejected record(s) were read, but the evidence store holds {n_e:,}, {n_b:,} and {n_r:,} "
                         f"of this file{NOTHING}")
        con.execute("COMMIT")
    except BaseException:
        con.execute("ROLLBACK")
        _delete_rows(con, [eid])
        raise


def iso(dt) -> str | None:
    if dt is None:
        return None
    return f"{dt:%Y-%m-%dT%H:%M:%S}" + (f".{dt.microsecond:06d}" if dt.microsecond else "") + "Z"


def _manifest(con, eid, p: "_Parser", sidecars, blocks, file_key, snaps, key_notes, bounds, tz: str,
              fmt: str | None, webhook_option: str | None) -> dict:
    from valkyrie_ir.sendgrid.schema import ALIASES
    unparsed, implausible, lo, hi, forms, assumed, capitalized, with_extra = con.execute(f"""
        SELECT count(*) FILTER (WHERE ts_utc IS NULL AND ts_raw IS NOT NULL
                                AND ({_unbounded('ts_raw', tz, fmt)}) IS NULL)
                 + count(*) FILTER (WHERE ts_raw IS NULL),
               count(*) FILTER (WHERE ts_utc IS NULL AND ({_unbounded('ts_raw', tz, fmt)}) IS NOT NULL),
               strftime(min(ts_utc), '%Y-%m-%dT%H:%M:%S.%fZ'), strftime(max(ts_utc), '%Y-%m-%dT%H:%M:%S.%fZ'),
               CAST(to_json(histogram(ts_form)) AS VARCHAR), count(*) FILTER (WHERE ts_assumed_tz),
               count(*) FILTER (WHERE event_raw IS NOT NULL AND event_raw <> lower(trim(event_raw))),
               count(*) FILTER (WHERE len(extra_keys) > 0)
        FROM sg_webhook_event WHERE evidence_id = ?""", [eid]).fetchone()
    shared = con.execute(f"""SELECT count(*) - count(DISTINCT dk) FROM
                             (SELECT {DEDUP_KEY.format(e='')} AS dk FROM sg_webhook_event WHERE evidence_id = ?)
                             WHERE dk IS NOT NULL""", [eid]).fetchone()[0]
    extra = con.execute("""SELECT k, count(*) FROM (SELECT unnest(extra_keys) AS k FROM sg_webhook_event
                                                   WHERE evidence_id = ?) GROUP BY 1 ORDER BY 2 DESC, 1""",
                        [eid]).fetchmany(MAX_EXAMPLES)
    extra_total = con.execute("""SELECT count(DISTINCT k) FROM (SELECT unnest(extra_keys) AS k FROM sg_webhook_event
                                                               WHERE evidence_id = ?)""", [eid]).fetchone()[0]
    flags = con.execute("""SELECT count(*) FILTER (WHERE signed_utc < last_event_utc),
                                  count(*) FILTER (WHERE epoch(signed_utc) - epoch(first_event_utc) > ?),
                                  count(*) FILTER (WHERE received_raw IS NOT NULL AND received_utc IS NULL)
                           FROM sg_webhook_batch WHERE evidence_id = ?""", [LATE_AFTER_S, eid]).fetchone()
    before, late, received_unread = (int(x or 0) for x in flags)
    from valkyrie_ir.sendgrid import privacy
    states = Counter(b["signature_state"] for b in p.batches)
    wids = sorted({b["webhook_id"] for b in p.batches if b["webhook_id"]})
    reasons = Counter(r[3] for r in p.rejects)
    unsigned = expected_unsigned(p.batches, lambda wid: bool(candidate_keys(file_key, snaps, wid)))
    return {
        "records_parsed": p.ordinal,
        "records_rejected": len(p.rejects),
        "form": p.form,
        "batches_total": len(p.batches),
        "batches": {f: sum(1 for b in p.batches if b["form"] == f) for f in FORMS if any(b["form"] == f
                                                                                         for b in p.batches)},
        "signature_states": {s: states[s] for s in STATES if states[s]},
        "batches_without_events": sum(1 for b in p.batches if b.get("_void")),
        "event_objects_in_batches_without_events": p.void_events,
        "batches_unsigned_where_expected": len(unsigned),
        "events_in_batches_unsigned_where_expected": sum(b["events"] for b, _ in unsigned),
        # Webhook IDs are text of the file: the manifest holds them masked, with the SHA-256 of all of them
        "webhook_ids": [masked(w) for w in wids[:MAX_EXAMPLES]],
        "webhook_ids_sha256": ids_sha256(wids),
        "webhook_ids_total": len(wids),
        "batches_without_webhook_id": sum(1 for b in p.batches if not b["webhook_id"]),
        "webhook_ids_not_read": p.unreadable_webhook_ids,
        # --webhook-id, masked like them; 'verify' reads the file again with the stored ID that has this SHA-256
        "webhook_id_option": masked(webhook_option),
        "webhook_id_option_sha256": (hashlib.sha256(webhook_option.encode("utf-8")).hexdigest()
                                     if webhook_option is not None else None),
        "keys_available": ([{"sha256": file_key["sha256"], "source": file_key["source"]}] if file_key else [])
                          + [{"sha256": k["sha256"], "source": k.get("source_shown", k["source"])}
                             for k in snaps][:MAX_EXAMPLES],
        "keys_available_total": (1 if file_key else 0) + len(snaps),
        "key_notes": key_notes[:MAX_EXAMPLES],
        "header_blocks": len(blocks) if blocks is not None else None,
        "batches_without_wire_format": sum(1 for b in p.batches if b["wire_format"] is False),
        "batches_with_authorization_header": sum(1 for b in p.batches if b["had_authorization"]),
        "batches_with_header_names_not_kept": sum(1 for b in p.batches if b["headers_total"] is not None
                                                  and b["headers_total"] > len(b["header_names"] or [])),
        "received_times_not_read": received_unread,
        "signed_before_an_event": before,
        "signed_over_25h_after_an_event": late,
        "reject_reasons": dict(reasons.most_common(MAX_EXAMPLES)),
        "reject_examples": [{"pointer": r[2], "reason": r[3]} for r in p.rejects[:5]],
        "events_with_capitalized_name": int(capitalized or 0),
        "events_sharing_a_key_in_file": int(shared or 0),
        "events_with_extra_keys": int(with_extra or 0),
        # key names are text of the file: one that reads as data (an address, an IP address) is a placeholder
        "extra_keys": [{"key": privacy.shown_key(k, i), "events": n} for i, (k, n) in enumerate(extra, 1)],
        "extra_keys_total": int(extra_total or 0),
        "ts_forms": json.loads(forms) if forms else {},
        "column_map": dict(COLUMN_MAP),
        "fields_not_in_export": sorted(f for f in ALIASES if f not in COLUMN_MAP),
        "ts_plausible_range": {"from_utc": f"{bounds[0]:%Y-%m-%dT%H:%M:%SZ}",
                               "to_utc": f"{bounds[1]:%Y-%m-%dT%H:%M:%SZ}"},
        "assume_tz": tz,
        "ts_format": fmt,
        "ts_assumed_tz": int(assumed or 0),
        "ts_unparsed": int(unparsed or 0),
        "ts_implausible": int(implausible or 0),
        "ts_min_utc": lo,
        "ts_max_utc": hi,
        **({"sidecars": sidecars} if sidecars else {}),
    }


def _unbounded(col: str, tz: str, fmt: str | None) -> str:
    from valkyrie_ir.sendgrid.ingest import ts_parse_sql
    return ts_parse_sql(col, tz, fmt)


# ----- reading a file again ('verify') ---------------------------------------------------------------------------

def reread(case, con, e: dict) -> tuple["_Parser | None", "Digests | None", str | None]:
    """Parse evidence ``e`` again as its intake did: with the header file and the key file it recorded (each must
    still have its recorded SHA-256), --webhook-id as given, and the snapshot keys the case held then. Returns
    (parser, the digests of its events, None), or (None, None, why it cannot be read)."""
    from valkyrie_ir.sendgrid.ingest import IntakeError, _compression
    eid = e["evidence_id"]
    path = case.resolve(e.get("path"))
    if path is None or not path.is_file():
        return None, None, "the file is missing, so its batches were not checked against it"
    blocks, file_key = None, None
    for s in e.get("sidecars") or []:
        sp = case.resolve(s.get("path"))
        try:
            with open(sp, "rb") as f:
                data = f.read()
        except (OSError, TypeError):
            return None, None, f"the file read with it ({s.get('path')}) is missing, so its batches were not checked"
        if hashlib.sha256(data).hexdigest() != s.get("sha256"):
            return None, None, (f"the file read with it ({s.get('path')}) has changed, so its batches were not "
                                f"checked")
        try:
            if s.get("role") == "headers":
                blocks = R.header_blocks(data, s.get("path"))
            elif s.get("role") == "verification key":
                text = data.decode("utf-8")
                file_key = {"sha256": S.key_sha256(text), "key": S.load_public_key(text), "webhook_id": None,
                            "source": f"--public-key-file {s['path']}"}
        except (ValueError, R.ReadError) as x:   # UnicodeDecodeError and MalformedKey are ValueErrors
            return None, None, f"the file read with it ({s.get('path')}) cannot be read ({x})"
    snaps, _notes = intake_snapshot_keys(case, con, eid)
    option = e.get("webhook_id_option")
    if e.get("webhook_id_option_sha256") is not None:
        # every batch of a file intaken with --webhook-id is stored with that ID
        stored = [w for (w,) in con.execute("SELECT DISTINCT webhook_id FROM sg_webhook_batch WHERE evidence_id = ? "
                                            "AND webhook_id IS NOT NULL", [eid]).fetchall()]
        option = next((w for w in stored if hashlib.sha256(w.encode("utf-8")).hexdigest()
                       == e["webhook_id_option_sha256"]), None)
        if option is None:
            return None, None, ("no stored batch names the webhook given with --webhook-id at intake, so its "
                                "batches were not checked against the file")
    d = Digests()
    try:
        p = parse(chunks(path, _compression(path), e.get("path")), eid, d, e.get("path"), blocks,
                  option, file_key, snaps)
    except (IntakeError, OSError, EOFError) as x:
        return None, None, f"cannot be read again ({x})"
    return p, d, None
