"""The Event Webhook block: batches and their signature states (rechecked with the keys in the case at report time),
events per type and what the webhook settings said it sends, repeats of one event, and the overlap with the
activity exports. Also the intake messages, the store checks and the projection into the activity analysis.

Repeats inside the pack: events with the same non-empty sg_event_id that agree on event, sg_message_id, recipient
and time to the second are copies of one event (redeliveries, overlapping logs). The copy kept is one from a batch
whose signature was valid at intake when there is one (copies can differ in their other fields, and only a valid
signature shows which one SendGrid sent), then the first by (evidence SHA-256, ordinal, evidence number). The
projection reads the store alone, so a batch that only the report's recheck finds valid does not take that place;
the block counts the differing copies left out although their batch is valid at report time. Events that share
an sg_event_id but disagree on those fields are not merged (placeholder IDs exist in SendGrid's own examples).
Events without an sg_event_id are kept, except the same record read again from a repeated observation (a file whose
content is already in the case, read under another path), which is one event; the activity analysis then matches
them like any record.

Webhook IDs, key sources, snapshot labels and the header values kept are text given at intake or read from a
request: every one that enters the block is shown as the reports show such text (``_Show``): e-mail-like text as
<email>, and a value that still holds a recipient address withheld.
"""

import base64
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path

from valkyrie_ir.sendgrid.webhook import intake as I
from valkyrie_ir.sendgrid.webhook import reader as R
from valkyrie_ir.sendgrid.webhook import signature as S
from valkyrie_ir.sendgrid.webhook.store import (BATCH_COLS, DEDUP_KEY, FIELDS, OUTBOUND_IP_EVENTS, RECEIVED_SQL,
                                                RECIPIENT_UA_EVENTS, derive_sql)

KEY = "webhook"
SOURCE_TYPE = I.SOURCE_TYPE
SHOWN = 20
NAME_SHOWN = 40           # characters shown of an event name or a key name
OTHER_NAMES = "(other values)"
# Event names -> the webhook setting that turns them on (GET /v3/user/webhooks/event/settings/all).
SETTING = {"processed": "processed", "dropped": "dropped", "delivered": "delivered", "deferred": "deferred",
           "bounce": "bounce", "open": "open", "click": "click", "spamreport": "spam_report",
           "unsubscribe": "unsubscribe", "group_unsubscribe": "group_unsubscribe",
           "group_resubscribe": "group_resubscribe", "account_status_change": "account_status_change"}
_PLAIN = re.compile(r"[A-Za-z0-9_\-=+/.:]{1,200}")   # text that can hold no address in any form: shown as it is


def entries(case) -> list[dict]:
    return [e for e in case.evidence if e.get("role") == "parsed" and e.get("source_type") == SOURCE_TYPE]


def _lst(xs) -> str:
    return ", ".join("'" + x.replace("'", "''") + "'" for x in xs)


def _rows(con, sql: str, params=None) -> list[dict]:
    cur = con.execute(sql, params or [])
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def _iso(dt) -> str | None:
    from valkyrie_ir.sendgrid.analyze import _iso as iso
    return iso(dt)


# ----- intake messages -------------------------------------------------------------------------------------------

def intake_lines(e: dict) -> list[str]:
    b = e.get("batches") or {}
    st = e.get("signature_states") or {}
    out = [f"{e.get('batches_total', 0):,} batch(es) in the {e.get('form')} form; {e.get('records_parsed', 0):,} "
           f"event(s) parsed, {e.get('records_rejected', 0):,} rejected",
           "signature check: " + (", ".join(f"{n:,} {s}" for s, n in st.items()) or "none")]
    if e.get("ts_min_utc"):
        out.append(f"event times {e['ts_min_utc']} to {e['ts_max_utc']}")
    if b.get("raw-body") and e.get("header_blocks") is None:
        out.append("no header file (NAME.headers.txt or --headers): the signatures cannot be checked")
    return out


def intake_warnings(e: dict) -> tuple[list[str], list[str]]:
    eid = e["evidence_id"]
    w, notes = [], []
    st = e.get("signature_states") or {}
    if st.get("invalid"):
        w.append(f"evidence {eid}: {st['invalid']:,} batch(es) verify with none of the keys tried although their "
                 f"bodies have the form SendGrid signs: the body or the timestamp differs from what was signed, "
                 f"another key signed them (a rotated key, another webhook), or SendGrid did not send them")
    if st.get("does not verify"):
        w.append(f"evidence {eid}: {st['does not verify']:,} batch(es) verify with none of the keys tried and their "
                 f"bodies are not in the form SendGrid signs: they were probably re-encoded after receipt")
    if st.get("not checked"):
        w.append(f"evidence {eid}: {st['not checked']:,} batch(es) not checked: no verification key for them in the "
                 f"case. Give --public-key-file (in a new case), or intake a configuration snapshot of the Event "
                 f"Webhook settings: the report checks them with the keys in the case then")
    if e.get("batches_unsigned_where_expected"):
        w.append(f"evidence {eid}: {e['batches_unsigned_where_expected']:,} batch(es) holding "
                 f"{e.get('events_in_batches_unsigned_where_expected', 0):,} event(s) carry no signature that can be "
                 f"checked (no request headers, a signature header missing or malformed) although one is expected: a "
                 f"verification key for their webhook is in the case, or other batches of the file carry signatures. "
                 f"Nothing shows that SendGrid sent them; the report gives the reason per batch")
    if st.get("not checkable"):
        notes.append(f"evidence {eid}: {st['not checkable']:,} batch(es) cannot be checked (no raw body, a header "
                     f"missing or a malformed signature header; the report gives the reason per batch)")
    if e.get("records_rejected"):
        ex = "; ".join(f"{x['pointer']}: {x['reason']}" for x in e.get("reject_examples", [])[:3])
        w.append(f"evidence {eid}: {e['records_rejected']:,} record(s) rejected ({ex})")
    if e.get("batches_without_events"):
        w.append(f"evidence {eid}: {e['batches_without_events']:,} POST(s) are not one JSON array of event objects "
                 f"(a probe, a health check or a request SendGrid did not send); each is kept as a batch without "
                 f"events and is one of the rejected records"
                 + (f". Their bodies hold {e['event_objects_in_batches_without_events']:,} event object(s) next to "
                    f"elements that are not objects; none of them is stored"
                    if e.get("event_objects_in_batches_without_events") else ""))
    bad = int(e.get("ts_unparsed") or 0) + int(e.get("ts_implausible") or 0)
    if bad:
        w.append(f"evidence {eid}: {bad:,} event(s) without a usable timestamp ({e.get('ts_unparsed', 0):,} unparsed, "
                 f"{e.get('ts_implausible', 0):,} implausible)")
    if e.get("form") == "events-only":
        notes.append(f"evidence {eid}: events saved without the POST bodies, so the signature cannot be checked")
    for n in e.get("key_notes") or []:
        notes.append(f"evidence {eid}: {n}")
    if e.get("signed_before_an_event") or e.get("signed_over_25h_after_an_event"):
        notes.append(f"evidence {eid}: {e.get('signed_before_an_event', 0):,} batch(es) signed before one of their "
                     f"events and {e.get('signed_over_25h_after_an_event', 0):,} signed more than 25 hours after one "
                     f"(SendGrid retries for up to 24 hours)")
    if e.get("ts_assumed_tz"):
        notes.append(f"evidence {eid}: {e['ts_assumed_tz']:,} event time(s) are text without a time zone (SendGrid "
                     f"writes Unix times, so the events were re-encoded after receipt) and were read as "
                     f"{e.get('assume_tz') or 'UTC'}; confirm the zone the receiver wrote (--assume-tz, in a new case)")
    if e.get("events_with_capitalized_name"):
        notes.append(f"evidence {eid}: {e['events_with_capitalized_name']:,} event name(s) not in lower case are "
                     f"read in lower case")
    if e.get("extra_keys_total"):
        notes.append(f"evidence {eid}: {e['extra_keys_total']:,} top-level key name(s) outside the documented event "
                     f"fields (custom arguments or new fields), kept verbatim")
    if e.get("batches_with_header_names_not_kept"):
        notes.append(f"evidence {eid}: {e['batches_with_header_names_not_kept']:,} POST(s) have more than "
                     f"{R.MAX_HEADER_NAMES} request headers; the names beyond that are not kept (the count of the "
                     f"headers and whether one is Authorization are)")
    if e.get("received_times_not_read"):
        notes.append(f"evidence {eid}: {e['received_times_not_read']:,} logged POST(s) have a received_utc without "
                     f"Z or an offset, which is not read as a time")
    if e.get("webhook_ids_not_read"):
        notes.append(f"evidence {eid}: {e['webhook_ids_not_read']:,} logged POST(s) have a webhook_id that is not "
                     f"printable text of at most {I.MAX_WEBHOOK_ID} characters; their webhook is not recorded")
    if e.get("same_content_as") is not None:
        notes.append(f"evidence {eid}: the same content as evidence {e['same_content_as']} (a repeated "
                     f"observation); it is read again and its events are counted once")
    return w, notes


# ----- store checks ----------------------------------------------------------------------------------------------

def _counts(con, table: str) -> dict:
    return dict(con.execute(f"SELECT evidence_id, count(*) FROM {table} GROUP BY 1").fetchall())


def check_store(con, ents: list[dict]) -> list[str]:
    """Differences between the store and the manifest: the batches, events and rejected records per evidence, the
    batches per form and per signature state, and the webhooks."""
    from valkyrie_ir import store
    if not all(store.has_table(con, t) for t in ("sg_webhook_batch", "sg_webhook_event", "sg_webhook_reject")):
        return [f"evidence {e['evidence_id']}: the store has no Event Webhook tables" for e in ents]
    nb, ne, nr = (_counts(con, t) for t in ("sg_webhook_batch", "sg_webhook_event", "sg_webhook_reject"))
    forms, states, hooks = defaultdict(dict), defaultdict(dict), defaultdict(set)
    for eid, form, state, n in con.execute("SELECT evidence_id, form, signature_state, count(*) FROM sg_webhook_batch "
                                           "GROUP BY ALL").fetchall():
        forms[eid][form] = forms[eid].get(form, 0) + n
        states[eid][state] = states[eid].get(state, 0) + n
    for eid, wid in con.execute("SELECT DISTINCT evidence_id, webhook_id FROM sg_webhook_batch "
                                "WHERE webhook_id IS NOT NULL").fetchall():
        hooks[eid].add(wid)
    out = []
    for e in ents:
        eid = e["evidence_id"]
        for what, got, want in (("batches", nb.get(eid, 0), e.get("batches_total")),
                                ("events", ne.get(eid, 0), e.get("records_parsed")),
                                ("rejected records", nr.get(eid, 0), e.get("records_rejected"))):
            if got != want:
                out.append(f"evidence {eid}: store has {got:,} Event Webhook {what}, manifest says {want}")
        if out and out[-1].startswith(f"evidence {eid}:"):
            continue
        if forms.get(eid, {}) != (e.get("batches") or {}):
            out.append(f"evidence {eid}: the store's Event Webhook batches per form differ from the manifest")
        if states.get(eid, {}) != (e.get("signature_states") or {}):
            out.append(f"evidence {eid}: the store's Event Webhook batches per signature state differ from the "
                       f"manifest")
        wids = sorted(hooks.get(eid, ()))
        if len(wids) != e.get("webhook_ids_total") or I.ids_sha256(wids) != e.get("webhook_ids_sha256"):
            out.append(f"evidence {eid}: the webhooks of the store's Event Webhook batches differ from the manifest")
    return out


def _bounds(e: dict) -> tuple[str, str]:
    rng = e.get("ts_plausible_range") or {}
    lo = (rng.get("from_utc") or "2009-01-01T00:00:00Z").replace("T", " ").rstrip("Z")
    hi = (rng.get("to_utc") or "2100-01-01T00:00:00Z").replace("T", " ").rstrip("Z")
    return lo, hi


def _same(col: str, a, b) -> bool:
    if col in ("header_names", "keys_tried"):
        return list(a or []) == list(b or [])
    return a == b


def verify_store(con, case, e: dict) -> list[str]:
    """'verify' for one Event Webhook file: the store against the manifest; every event's record_id, row hash and
    stored fields against its stored record; and the file read again as intake read it (intake.reread), with the
    header and key files and the snapshot keys of its intake, against every stored batch column, the rejected records
    and the number, order, place and SHA-256 of the events."""
    eid, sha = e["evidence_id"], e["sha256"]
    out = check_store(con, [e])
    if out:
        return out
    repeated = e.get("same_content_as") is not None
    lo, hi = _bounds(e)
    tz = e.get("assume_tz") or "UTC"
    checks = [("their row hash is not the SHA-256 of their record", "sha256(CAST(e.raw AS VARCHAR)) <> e.row_sha256"),
              ("their record_id is not the one their evidence and number give",
               f"e.record_id <> {I.record_id_sql(sha, eid, repeated, 'e.ordinal')}")]
    checks += [(f"the stored {c} differs from the value read from their record", f"e.{c} IS DISTINCT FROM d.{c}")
               for c in FIELDS]
    src = f"SELECT ordinal, raw FROM sg_webhook_event WHERE evidence_id = {int(eid)}"
    bad = con.execute(f"SELECT {', '.join(f'count(*) FILTER (WHERE {c})' for _, c in checks)}, count(*), "
                      f"count(DISTINCT e.ordinal), min(e.ordinal), max(e.ordinal) "
                      f"FROM sg_webhook_event e JOIN ({derive_sql(src, lo, hi, tz, e.get('ts_format'))}) d "
                      f"USING (ordinal) "
                      f"WHERE e.evidence_id = ?", [eid]).fetchone()
    for (what, _), n in zip(checks, bad):
        if n:
            out.append(f"evidence {eid}: {n:,} Event Webhook event(s): {what}")
    total, distinct, first, last = bad[len(checks):]
    if total and (distinct != total or first != 1 or last != total):
        out.append(f"evidence {eid}: the Event Webhook event numbers are not 1 to {total:,}, each once")
    n = con.execute(f"""
        SELECT count(*) FROM sg_webhook_batch b
        LEFT JOIN (SELECT batch_index, count(*) AS n, min(ts_utc) AS lo, max(ts_utc) AS hi FROM sg_webhook_event
                   WHERE evidence_id = ? GROUP BY 1) x USING (batch_index)
        LEFT JOIN (SELECT batch_index, count(*) AS r FROM sg_webhook_reject WHERE evidence_id = ? GROUP BY 1) y
             USING (batch_index)
        WHERE b.evidence_id = ? AND (b.events <> coalesce(x.n, 0) OR b.events_rejected <> coalesce(y.r, 0)
              OR b.first_event_utc IS DISTINCT FROM x.lo OR b.last_event_utc IS DISTINCT FROM x.hi
              OR b.received_utc IS DISTINCT FROM {RECEIVED_SQL.format(c='b.received_raw')})""",
                    [eid, eid, eid]).fetchone()[0]
    if n:
        out.append(f"evidence {eid}: {n:,} Event Webhook batch row(s) disagree with their events (count, rejected "
                   f"records or first and last time) or with their own received time")
    p, digests, why = I.reread(case, con, e)
    if p is None:
        return out + [f"evidence {eid}: {why}"]
    if p.form != e.get("form"):
        out.append(f"evidence {eid}: the file is read as the {p.form} form now, the manifest says {e.get('form')}")
    stored = _rows(con, "SELECT * FROM sg_webhook_batch WHERE evidence_id = ? ORDER BY batch_index", [eid])
    if len(stored) != len(p.batches):
        return out + [f"evidence {eid}: the file gives {len(p.batches):,} Event Webhook batch(es) now, the store "
                      f"holds {len(stored):,}"]
    differ: dict[str, list[int]] = {}
    for a, b in zip(stored, p.batches):
        for c in BATCH_COLS:
            if not _same(c, a[c], b.get(c)):
                differ.setdefault(c, []).append(a["batch_index"])
    for c, idx in differ.items():
        out.append(f"evidence {eid}: {len(idx):,} Event Webhook batch(es) whose stored {c} differs from what the "
                   f"file and the files read with it give now (the first: batch {idx[0]})")
    rej = sorted(con.execute("SELECT batch_index, json_pointer, reason FROM sg_webhook_reject WHERE evidence_id = ?",
                             [eid]).fetchall())
    if rej != sorted((r[1], r[2], r[3]) for r in p.rejects):
        out.append(f"evidence {eid}: the stored rejected Event Webhook records differ from what the file gives now "
                   f"({len(rej):,} stored, {len(p.rejects):,} read)")
    have = I.Digests()
    cur = con.execute("SELECT ordinal, batch_index, json_pointer, event_index, row_sha256 FROM sg_webhook_event "
                      "WHERE evidence_id = ? ORDER BY ordinal", [eid])
    while True:
        rows = cur.fetchmany(50_000)
        if not rows:
            break
        for o, bi, ptr, idx, rsha in rows:
            d = have.batches.get(bi)
            if d is None:
                d = have.batches[bi] = [0, hashlib.sha256()]
            d[0] += 1
            d[1].update(I.Digests.line(o, ptr, idx, rsha))
    a, b = have.result(), digests.result()
    wrong = sorted(i for i in set(a) | set(b) if a.get(i) != b.get(i))
    if wrong:
        out.append(f"evidence {eid}: {len(wrong):,} Event Webhook batch(es) whose stored events differ in number, "
                   f"order, place or SHA-256 from what the file gives now (the first: batch {wrong[0]})")
    return out


# ----- the evidence bytes ----------------------------------------------------------------------------------------

def iter_values(path: Path, batches: list[dict], form: str | None):
    """Per batch, in file order, as soon as its bytes are read: (batch_index, SHA-256 of the bytes at its recorded
    place in the decompressed file, its body bytes). The body is the bytes themselves for raw-body batches and the
    decoded body of the logged POST for batch-log batches; None for events-only batches (whose place is the whole
    file). Only the batch being read is held in memory; a batch whose place lies beyond the end of the file is not
    yielded."""
    from valkyrie_ir.sendgrid.ingest import _compression
    comp = _compression(path)
    it = I.chunks(path, comp, str(path))
    if form == "events-only":
        h = hashlib.sha256()
        for c in it:
            h.update(c)
        for b in batches:
            yield b["batch_index"], h.hexdigest(), None
        return
    want = sorted(batches, key=lambda b: b["byte_start"])
    k, pos, cur = 0, 0, None
    for c in it:
        start = 0
        while start < len(c) and k < len(want):
            b = want[k]
            lo, hi = b["byte_start"], b["byte_start"] + b["byte_length"]
            if pos + start < lo:
                start = min(len(c), lo - pos)
                continue
            if cur is None:
                cur = []
            end = min(len(c), hi - pos)
            cur.append(c[start:end])
            start = end
            if pos + end >= hi:
                data = b"".join(cur)
                cur = None
                k += 1
                yield b["batch_index"], hashlib.sha256(data).hexdigest(), _body(b, data)
                del data
        pos += len(c)
        if k >= len(want):
            break


def _body(b: dict, data: bytes) -> bytes | None:
    if b["form"] == "raw-body":
        return data
    try:
        v = R.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):   # UnicodeDecodeError is a ValueError
        return None
    if not isinstance(v, dict) or getattr(v, "repeated", None):
        return None
    try:
        if "body_b64" in v:
            return None if "body" in v else base64.b64decode(v["body_b64"].encode("ascii"), validate=True)
        return v["body"].encode("utf-8") if type(v.get("body")) is str else None
    except (ValueError, AttributeError):
        return None


def current_keys(case, con, e: dict, snaps: list[dict] | None = None) -> list[dict]:
    """The keys in the case now for evidence ``e``: its key file (when it still has its recorded SHA-256), then the
    snapshot keys (``snaps``, else read from the store)."""
    out = []
    for s in e.get("sidecars") or []:
        if s.get("role") != "verification key":
            continue
        p = case.resolve(s["path"])
        try:
            data = p.read_bytes() if p is not None and p.is_file() else None
        except OSError:
            data = None
        if data is None or hashlib.sha256(data).hexdigest() != s["sha256"]:
            continue
        try:
            text = data.decode("utf-8")
            out.append({"sha256": S.key_sha256(text), "key": S.load_public_key(text), "webhook_id": None,
                        "source": f"--public-key-file {s['path']}"})
        except (UnicodeDecodeError, S.MalformedKey):
            continue
    return out + (I.snapshot_keys(case, con)[0] if snaps is None else snaps)


# ----- projection ------------------------------------------------------------------------------------------------

def _sha_values(ents: list[dict]) -> str:
    return "VALUES " + ", ".join(f"({int(e['evidence_id'])}, '{e['sha256']}')" for e in ents)


def copy_key(e: str = "e.", s: str = "s.") -> str:
    """The key two copies of one event share: DEDUP_KEY for an event with an sg_event_id; for one without, its
    place in the file's content (evidence SHA-256 and record number), so that the same record read again from a
    repeated observation (the same content under another path) is one event, while two ID-less events of one file
    are two."""
    return f"coalesce({DEDUP_KEY.format(e=e)}, 'file:' || {s}sha || ':' || CAST({e}ordinal AS VARCHAR))"


# The order in which the copies of one event are kept: a copy from a batch whose signature was valid at intake first.
KEEP_ORDER = "(coalesce(vb.signature_state, '') <> 'valid'), s.sha, e.ordinal, e.evidence_id"
_BATCH_JOIN = ("LEFT JOIN sg_webhook_batch vb ON vb.evidence_id = e.evidence_id AND vb.batch_index = e.batch_index")


def kept_sql(case, cols: str = "e.*") -> str:
    """The events of the case's webhook evidence with their repeats removed (see the module docstring)."""
    ents = entries(case)
    ids = ", ".join(str(int(e["evidence_id"])) for e in ents) or "NULL"
    if len(ents) == 1 and not ents[0].get("events_sharing_a_key_in_file"):
        return f"SELECT {cols} FROM sg_webhook_event e WHERE e.evidence_id IN ({ids})"
    return (f"SELECT {cols} FROM sg_webhook_event e JOIN ({_sha_values(ents)}) s(evidence_id, sha) "
            f"ON s.evidence_id = e.evidence_id {_BATCH_JOIN} "
            f"QUALIFY row_number() OVER (PARTITION BY {copy_key()} ORDER BY {KEEP_ORDER}) = 1")


def projection_sql(case) -> str | None:
    if not entries(case):
        return None
    from valkyrie_ir.sendgrid.ingest import URL_DOMAIN_SQL
    return f"""
        SELECT k.evidence_id, k.ordinal, k.record_id, k.row_sha256, k.ts_raw, k.ts_utc, k.ts_precision,
               k.ts_assumed_tz, k.event, k.sg_message_id AS message_id,
               CASE WHEN coalesce(k.sg_message_id, '') = '' THEN NULL ELSE split_part(k.sg_message_id, '.', 1) END
                   AS msg_root,
               NULL AS recv_message_id, NULL AS api_key_id, NULL AS credential_id, k.email,
               nullif(regexp_extract(k.email, '@([^@\\s<>|`"]+)$', 1), '') AS email_domain,
               NULL AS from_addr, NULL AS subject, NULL AS originating_ip,
               CASE WHEN k.event IN ({_lst(OUTBOUND_IP_EVENTS)}) THEN k.ip END AS outbound_ip,
               NULL AS outbound_ip_type, coalesce(nullif(k.reason, ''), k.response) AS reason,
               k.url AS url, {URL_DOMAIN_SQL.format(u='k.url')} AS url_domain, NULL AS mx, NULL AS attempt,
               k.asm_group_id, k.template_id, k.category, NULL AS subuser,
               CASE WHEN k.event IN ({_lst(RECIPIENT_UA_EVENTS)}) THEN k.useragent END AS user_agent, k.raw AS raw
        FROM ({kept_sql(case)}) k"""


# ----- text given at intake --------------------------------------------------------------------------------------

class _Show:
    """Text given at intake or read from a request (webhook IDs, key sources, snapshot labels, header values, event
    and key names, sg_event_id values) as the reports show it: e-mail-like text and a recipient address of the case
    in any form the privacy module reads as <email>, and a value that still holds a recipient address, as it is or
    cut to ``limit`` characters, withheld (analyze._redact_tree with the privacy gate). ``withheld`` counts the
    distinct values withheld."""

    def __init__(self, con):
        from valkyrie_ir.sendgrid import analyze as A
        self.A = A
        self.names = A.recipient_names(con)
        self.gate = self.names.gate()
        self.cache: dict = {}
        self.held: set = set()

    def __call__(self, v, limit: int | None = None):
        if not isinstance(v, str) or not v or _PLAIN.fullmatch(v):
            return v if limit is None or not isinstance(v, str) else v[:limit]
        k = (v, limit)
        if k not in self.cache:
            if len(self.cache) > 100_000:
                self.cache.clear()
            out = self.A._redact_tree(v, self.gate, keys=self.names.keys)
            if limit is not None and out != self.A.ADDRESS_WITHHELD and len(out) > limit:
                cut = self.A._redact_tree(out[:limit], self.gate, keys=self.names.keys)
                out = cut if cut == self.A.ADDRESS_WITHHELD else out[:limit]
            if out == self.A.ADDRESS_WITHHELD:
                self.held.add(v)
            self.cache[k] = out
        return self.cache[k]

    @property
    def withheld(self) -> int:
        return len(self.held)


# ----- the block -------------------------------------------------------------------------------------------------

RECHECKED = ("invalid", "does not verify", "not checked")


def _recheck(case, con, ents: list[dict], keys_of: dict) -> dict:
    """Batches not valid at intake, checked again with keys that were not tried then (``keys_of``: the keys in the
    case now per evidence). Returns {(evidence, batch): new state fields}."""
    from valkyrie_ir.case import CaseError
    out = {}
    for e in ents:
        keys = keys_of[e["evidence_id"]]
        if not keys:
            continue
        todo = []
        for b in _rows(con, f"""SELECT * FROM sg_webhook_batch WHERE evidence_id = ? AND form <> 'events-only'
                                AND signature_state IN ({_lst(RECHECKED)}) ORDER BY batch_index""",
                       [e["evidence_id"]]):
            cands = [k for k in I.candidate_keys(None, keys, b["webhook_id"]) if k["sha256"] not in
                     (b["keys_tried"] or [])]
            if cands:
                todo.append((b, cands))
        if not todo:
            continue
        path = case.resolve(e.get("path"))
        by_index = {b["batch_index"]: (b, cands) for b, cands in todo}
        why = "the file is missing"
        if path is not None and path.is_file():
            why = "the file has changed"
            try:
                # One batch at a time: each body is checked and dropped before the next is read.
                for i, sha, body in iter_values(path, [b for b, _ in todo], e.get("form")):
                    b, cands = by_index[i]
                    if sha == b["value_sha256"] and body is not None and b["ts_header"] is not None \
                            and b["signature_header"] is not None:
                        out[(e["evidence_id"], i)] = _recheck_one(b, cands, body)
            except (OSError, EOFError, ValueError, CaseError):   # a damaged file keeps the intake state
                why = "the file cannot be read"
        for b, _cands in todo:
            key = (e["evidence_id"], b["batch_index"])
            if key not in out:
                out[key] = {"signature_state": b["signature_state"], "checked": "intake",
                            "signature_reason": b["signature_reason"] + f" (not checked again at report time: {why})"}
    return out


def _recheck_one(b: dict, cands: list[dict], body: bytes) -> dict:
    nb = dict(b, _has_headers=True)
    tried = list(b["keys_tried"] or [])
    I.check_signature(nb, S.digest(b["ts_header"], body), cands)
    nb["keys_tried"] = tried + nb["keys_tried"]
    if nb["signature_state"] != "valid":
        nb["signature_reason"] = nb["signature_reason"].replace(f"none of the {len(cands)} key(s)",
                                                                f"none of the {len(nb['keys_tried'])} key(s)")
    res = {k: nb.get(k) for k in ("signature_state", "signature_reason", "key_sha256", "key_source",
                                  "key_webhook_id", "keys_tried")}
    res["checked"] = "report"
    return res


def _batches(case, con, ents: list[dict]) -> list[dict]:
    rows = _rows(con, f"""SELECT * EXCLUDE (header_names), len(header_names) AS headers_kept
                          FROM sg_webhook_batch
                          WHERE evidence_id IN ({', '.join(str(int(e['evidence_id'])) for e in ents)})
                          ORDER BY evidence_id, batch_index""")
    snaps = I.snapshot_keys(case, con)[0]
    keys_of = {e["evidence_id"]: current_keys(case, con, e, snaps) for e in ents}
    re_ = _recheck(case, con, ents, keys_of)
    by_evidence = defaultdict(list)
    for r in rows:
        r["checked"] = "intake"
        r.update(re_.get((r["evidence_id"], r["batch_index"]), {}))
        r["unsigned_where_expected"] = False
        by_evidence[r["evidence_id"]].append(r)
    # Batches without a signature that can be read, where one is expected (with the keys in the case now).
    for eid, rs in by_evidence.items():
        keys = keys_of.get(eid) or []
        for r, gap in I.expected_unsigned(rs, lambda wid, keys=keys: any(
                wid is None or k["webhook_id"] is None or k["webhook_id"] == wid for k in keys)):
            r["unsigned_where_expected"] = True
            r["signature_reason"] += f" ({gap}; {EXPECTED})"
    for r in rows:
        del r["signature_header"]
        # the webhook of a batch: the one recorded, else the one whose snapshot key verifies it
        r["webhook"] = r["webhook_id"] or (r["key_webhook_id"] if r["signature_state"] == "valid" else None)
        for k in ("received_utc", "signed_utc", "first_event_utc", "last_event_utc"):
            r[k] = _iso(r[k])
    return rows


EXPECTED = ("a signature is expected: a verification key for this webhook is in the case, or other batches of the "
            "file carry signatures")


def _load_batches(con, rows: list[dict]) -> None:
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_wh_batch (evidence_id INTEGER, batch_index INTEGER,
                   state VARCHAR, webhook VARCHAR)""")
    if rows:
        con.execute("""INSERT INTO vk_wh_batch SELECT unnest(from_json(?, '["INTEGER"]')),
                       unnest(from_json(?, '["INTEGER"]')), unnest(from_json(?, '["VARCHAR"]')),
                       unnest(from_json(?, '["VARCHAR"]'))""",
                    [json.dumps([r[k] for r in rows]) for k in ("evidence_id", "batch_index", "signature_state",
                                                                 "webhook")])


def _per_evidence(rows: list[dict]) -> list[dict]:
    out = {}
    for r in rows:
        k = (r["evidence_id"], r["form"])
        g = out.setdefault(k, {"evidence_id": r["evidence_id"], "form": r["form"], "batches": 0, "events": 0,
                               "events_rejected": 0, "batches_without_events": 0, "bytes": 0, "signed_from": None,
                               "signed_to": None, "events_from": None, "events_to": None, "states": Counter(),
                               "key_sources": set(), "webhooks": set(), "webhook_not_recorded": 0,
                               "checked_at_report": 0, "without_wire_format": 0, "with_authorization": 0,
                               "with_header_names_not_kept": 0})
        g["batches"] += 1
        g["events"] += r["events"] or 0
        g["events_rejected"] += r["events_rejected"] or 0
        g["batches_without_events"] += not r["events"] and r["form"] != "events-only"
        g["bytes"] += r["body_bytes"] or 0
        for lo, hi, v in (("signed_from", "signed_to", r["signed_utc"]),
                          ("events_from", "events_to", r["first_event_utc"]),
                          ("events_from", "events_to", r["last_event_utc"])):
            if v:
                g[lo] = min(g[lo] or v, v)
                g[hi] = max(g[hi] or v, v)
        g["states"][r["signature_state"]] += 1
        if r["key_source"]:
            g["key_sources"].add(r["key_source"])
        if r["webhook"]:
            g["webhooks"].add(r["webhook"])
        else:
            g["webhook_not_recorded"] += 1
        g["checked_at_report"] += r["checked"] == "report"
        g["without_wire_format"] += r["wire_format"] is False
        g["with_authorization"] += bool(r["had_authorization"])
        g["with_header_names_not_kept"] += (r["headers_total"] or 0) > (r["headers_kept"] or 0)
    res = []
    for g in out.values():
        g["states"] = {s: g["states"][s] for s in I.STATES if g["states"][s]}
        g["key_sources"] = sorted(g["key_sources"])
        g["webhooks"] = sorted(g["webhooks"])
        res.append(g)
    return res


def _webhook_settings(case, con) -> list[dict]:
    if not any(e.get("role") == "parsed" and e.get("source_type") == "sendgrid-config" for e in case.evidence):
        return []
    from valkyrie_ir.sendgrid import config
    return config.event_webhooks(con, case)


def _nearest(snaps: list[dict], at):
    """The snapshot whose collection time is nearest to ``at`` (the later one on a tie)."""
    from valkyrie_ir.sendgrid.analyze import _parse_iso
    best, bd = None, None
    for s in snaps:
        c = s.get("collected_utc")
        c = _parse_iso(c) if isinstance(c, str) else c
        if c is None or at is None:
            d = timedelta.max
        else:
            d = abs(c - at)
        if best is None or d < bd or (d == bd and str(s.get("collected_utc")) >= str(best.get("collected_utc"))):
            best, bd = s, d
    return best


def _event_types(con, settings: list[dict], show: _Show) -> tuple[list[dict], dict]:
    """The events per webhook and type, each with what the snapshot of the settings nearest in time says, and the
    names that are not SendGrid event types: the SHOWN most common of them, the rest counted in one row."""
    from valkyrie_ir.sendgrid.analyze import _parse_iso
    known = _lst(SETTING)
    rows = _rows(con, f"""SELECT b.webhook, k.event, count(*) AS events, min(k.ts_utc) AS first_utc,
                                 max(k.ts_utc) AS last_utc
                          FROM vk_wh_kept k JOIN vk_wh_batch b USING (evidence_id, batch_index)
                          WHERE k.event IN ({known})
                          GROUP BY ALL ORDER BY b.webhook NULLS LAST, k.event""")
    other = _rows(con, f"""SELECT b.webhook, k.event, count(*) AS events, min(k.ts_utc) AS first_utc,
                                  max(k.ts_utc) AS last_utc
                           FROM vk_wh_kept k JOIN vk_wh_batch b USING (evidence_id, batch_index)
                           WHERE k.event IS NULL OR k.event NOT IN ({known})
                           GROUP BY ALL ORDER BY events DESC, b.webhook NULLS LAST, k.event NULLS LAST
                           LIMIT {SHOWN}""")
    o_events, o_names = con.execute(f"""SELECT count(*), count(DISTINCT coalesce(event, chr(0))) FROM vk_wh_kept
                                        WHERE event IS NULL OR event NOT IN ({known})""").fetchone()
    by_wh = defaultdict(list)
    for s in settings:
        by_wh[s.get("webhook_id")].append(s)
    seen = set()
    for r in rows:
        seen.add((r["webhook"], r["event"]))
        r["first_utc"], r["last_utc"] = _iso(r["first_utc"]), _iso(r["last_utc"])
        r["configured"], r["snapshot"], r["settings_conflict"] = _configured(r["webhook"], r["event"], by_wh,
                                                                             _parse_iso(r["last_utc"]), show)
        r["not_sent"] = False
    # The types the nearest snapshot names for a webhook that its batches hold no event of: set to send (no event
    # happened, or the batches are incomplete), or not set to send (such events are not in its batches whatever
    # happened).
    last_of = defaultdict(lambda: None)
    for r in rows + other:
        t = _parse_iso(r["last_utc"]) if isinstance(r["last_utc"], str) else r["last_utc"]
        if r["webhook"] and t is not None and (last_of[r["webhook"]] is None or t > last_of[r["webhook"]]):
            last_of[r["webhook"]] = t
    for wh in sorted({r["webhook"] for r in rows + other if r["webhook"]}):
        snap = _nearest(by_wh.get(wh, []), last_of[wh])
        if not snap:
            continue
        label, off = show(str(snap.get("snapshot"))), snap.get("enabled") is False
        for ev, setting in SETTING.items():
            v = (snap.get("events") or {}).get(setting)
            if (wh, ev) in seen or v is None:
                continue
            if v and not off:
                text = f"set to send in snapshot {label}; no event of this type in the batches"
            elif v:
                text = f"set to send, but the webhook is disabled in snapshot {label}; no event of this type in the " \
                       f"batches"
            else:
                text = f"not set to send in snapshot {label}; no event of this type in the batches"
            rows.append({"webhook": wh, "event": ev, "events": 0, "first_utc": None, "last_utc": None,
                         "configured": text, "snapshot": label, "settings_conflict": False,
                         "not_sent": bool(off or not v)})
    shown_other = 0
    for r in other:
        shown_other += r["events"]
        name = "(no event name)" if r["event"] is None else show(r["event"], NAME_SHOWN)
        rows.append({"webhook": r["webhook"], "event": name, "events": r["events"], "first_utc": _iso(r["first_utc"]),
                     "last_utc": _iso(r["last_utc"]), "configured": "not a type the settings name", "snapshot": None,
                     "settings_conflict": False, "not_sent": False, "not_an_event_type": True})
    if o_events > shown_other:
        rows.append({"webhook": None, "event": f"{OTHER_NAMES}: {o_names - len(other):,} more name(s)",
                     "events": o_events - shown_other, "first_utc": None, "last_utc": None,
                     "configured": "not a type the settings name", "snapshot": None, "settings_conflict": False,
                     "not_sent": False, "not_an_event_type": True})
    for r in rows:
        r["webhook"] = show(r["webhook"])
    return rows, {"events": o_events, "names": o_names}


CONFLICT = ("the settings changed between these events and the snapshot, or the batches are from another webhook "
            "than the one recorded")


def _configured(wh, ev, by_wh, at, show) -> tuple[str, str | None, bool]:
    """What the snapshot nearest in time ``at`` says webhook ``wh`` sends of event type ``ev``, for a type its
    batches hold events of: (text, snapshot label, whether the snapshot says it does not send them)."""
    if wh is None:
        return "webhook not recorded", None, False
    snaps = by_wh.get(wh)
    if not snaps:
        return "no snapshot of this webhook", None, False
    s = _nearest(snaps, at)
    label = show(str(s.get("snapshot")))
    if s.get("enabled") is False:
        return f"the webhook is disabled in snapshot {label}, yet its batches hold events of this type: {CONFLICT}", \
            label, True
    setting = SETTING.get(ev or "")
    if setting is None:
        return "not a type the settings name", label, False
    v = (s.get("events") or {}).get(setting)
    if v is True:
        return f"set to send in snapshot {label}", label, False
    if v is False:
        return f"not set to send in snapshot {label}, yet the batches hold events of this type: {CONFLICT}", label, \
            True
    return f"not shown in snapshot {label}", label, False


def _duplicates(con) -> dict:
    con.execute(f"""CREATE OR REPLACE TEMP TABLE vk_wh_dk AS
                    SELECT e.evidence_id, e.ordinal, e.record_id, e.json_pointer, e.sg_event_id, e.row_sha256,
                           {DEDUP_KEY.format(e='e.')} AS dk, {copy_key()} AS ck, s.sha,
                           row_number() OVER (PARTITION BY {copy_key()} ORDER BY {KEEP_ORDER}) AS n,
                           wb.state AS state
                    FROM sg_webhook_event e JOIN vk_wh_ids s ON s.evidence_id = e.evidence_id {_BATCH_JOIN}
                    LEFT JOIN vk_wh_batch wb ON wb.evidence_id = e.evidence_id AND wb.batch_index = e.batch_index""")
    con.execute("""CREATE OR REPLACE TEMP TABLE vk_wh_dup AS
                   SELECT d.*, first(evidence_id) OVER w AS kept_evidence, first(ordinal) OVER w AS kept_ordinal,
                          first(json_pointer) OVER w AS kept_pointer, first(record_id) OVER w AS kept_record,
                          first(row_sha256) OVER w AS kept_sha, first(state) OVER w AS kept_state
                   FROM vk_wh_dk d
                   WINDOW w AS (PARTITION BY ck ORDER BY n
                                ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)
                   QUALIFY count(*) OVER (PARTITION BY ck) > 1""")
    # An sg_event_id on events that differ: counted as events after their repeats are removed (one per copy key).
    t = con.execute("""SELECT (SELECT count(*) FROM vk_wh_dup WHERE n > 1),
                              (SELECT count(*) FROM vk_wh_dup WHERE n > 1 AND row_sha256 <> kept_sha),
                              (SELECT count(*) FROM vk_wh_dup WHERE n > 1 AND row_sha256 <> kept_sha
                               AND kept_state = 'valid'),
                              (SELECT count(*) FROM vk_wh_dup WHERE n > 1 AND row_sha256 <> kept_sha
                               AND state = 'valid' AND kept_state IS DISTINCT FROM 'valid'),
                              (SELECT count(DISTINCT ck) FROM vk_wh_dup),
                              (SELECT count(DISTINCT ck) FROM vk_wh_dk WHERE dk IS NULL),
                              (SELECT count(*) FROM (SELECT sg_event_id FROM vk_wh_dk WHERE dk IS NOT NULL
                                                     GROUP BY 1 HAVING count(DISTINCT dk) > 1)),
                              (SELECT count(DISTINCT dk) FROM vk_wh_dk WHERE dk IS NOT NULL AND sg_event_id IN
                                  (SELECT sg_event_id FROM vk_wh_dk WHERE dk IS NOT NULL GROUP BY 1
                                   HAVING count(DISTINCT dk) > 1))""").fetchone()
    return {"repeats_removed": t[0], "differing_copies": t[1], "differing_copies_kept_valid": t[2],
            "differing_copies_valid_left_out": t[3], "events_repeated": t[4], "events_without_id": t[5],
            "ids_on_different_events": t[6], "events_with_shared_id": t[7]}


DUP_COLUMNS = ["kind", "sg_event_id", "kept_evidence_id", "kept_pointer", "kept_record_id", "copy_evidence_id",
               "copy_pointer", "copy_record_id", "kept_signature_state", "copy_signature_state"]
DUP_SQL = """
    SELECT CASE WHEN row_sha256 = kept_sha THEN 'repeat' ELSE 'differing copy' END AS kind, sg_event_id,
           kept_evidence AS kept_evidence_id, kept_pointer, kept_record AS kept_record_id,
           evidence_id AS copy_evidence_id, json_pointer AS copy_pointer, record_id AS copy_record_id,
           kept_state AS kept_signature_state, state AS copy_signature_state
    FROM vk_wh_dup WHERE n > 1
    UNION ALL
    SELECT 'one ID on different events', d.sg_event_id, NULL, NULL, NULL, d.evidence_id, d.json_pointer, d.record_id,
           NULL, d.state
    FROM vk_wh_dk d WHERE d.dk IS NOT NULL AND d.sg_event_id IN
        (SELECT sg_event_id FROM vk_wh_dk WHERE dk IS NOT NULL GROUP BY 1 HAVING count(DISTINCT dk) > 1)
    ORDER BY kind, sg_event_id, copy_evidence_id, copy_record_id"""


def _overlap(con, case, ents: list[dict]) -> dict:
    """Analyzed records with a webhook copy: how many also have an activity export copy, and of the others (in the
    webhook batches only, or also in Email Logs details) their span and how many lie in time no export covers."""
    from valkyrie_ir.sendgrid import sources
    wh = [e["evidence_id"] for e in ents]
    act = [e["evidence_id"] for e in case.evidence if sources.is_activity_entry(e)]
    w, x = "[" + ", ".join(map(str, wh)) + "]", "[" + ", ".join(map(str, act)) + "]"
    r = con.execute(f"""
        SELECT count(*) FILTER (WHERE len(list_intersect(k.evs, {x}::INTEGER[])) > 0),
               count(*) FILTER (WHERE len(list_intersect(k.evs, {x}::INTEGER[])) = 0),
               min(s.ts_utc) FILTER (WHERE len(list_intersect(k.evs, {x}::INTEGER[])) = 0),
               max(s.ts_utc) FILTER (WHERE len(list_intersect(k.evs, {x}::INTEGER[])) = 0),
               count(*) FILTER (WHERE len(list_intersect(k.evs, {x}::INTEGER[])) = 0 AND s.ts_utc IS NOT NULL
                                AND NOT EXISTS (SELECT 1 FROM vk_cover c WHERE NOT c.complete AND s.ts_utc >= c.lo
                                                AND s.ts_utc < c.hi))
        FROM vk_keep k JOIN sg_ev s USING (evidence_id, ordinal)
        WHERE len(list_intersect(k.evs, {w}::INTEGER[])) > 0""").fetchone()
    return {"with_activity_copy": r[0], "webhook_only": r[1], "webhook_only_from_utc": _iso(r[2]),
            "webhook_only_to_utc": _iso(r[3]), "webhook_only_outside_exports": r[4],
            "activity_exports": len(act)}


def analyze(case, con, a: dict, top: int) -> dict | None:
    ents = entries(case)
    if not ents:
        return None
    show = _Show(con)
    con.execute("CREATE OR REPLACE TEMP TABLE vk_wh_ids AS SELECT * FROM (" + _sha_values(ents)
                + ") v(evidence_id, sha)")
    cols = "e.evidence_id, e.ordinal, e.batch_index, e.event, e.ts_utc"
    con.execute(f"CREATE OR REPLACE TEMP TABLE vk_wh_kept AS {kept_sql(case, cols)}")
    rows = _batches(case, con, ents)
    _load_batches(con, rows)
    settings = _webhook_settings(case, con)
    types, other_names = _event_types(con, settings, show)
    dups = _duplicates(con)
    overlap = _overlap(con, case, ents)
    unverified = con.execute("""SELECT count(*) FROM vk_wh_kept k LEFT JOIN vk_wh_batch b
                                USING (evidence_id, batch_index)
                                WHERE b.state IS DISTINCT FROM 'valid'""").fetchone()[0]
    unsigned = [r for r in rows if r["unsigned_where_expected"]]
    states = Counter(r["signature_state"] for r in rows)
    forms = Counter(r["form"] for r in rows)
    ts = con.execute("""SELECT CAST(to_json(histogram(ts_form)) AS VARCHAR),
                               count(*) FILTER (WHERE event_raw IS NOT NULL AND event_raw <> lower(trim(event_raw))),
                               count(*) FILTER (WHERE len(extra_keys) > 0),
                               count(*) FILTER (WHERE ts_utc IS NULL)
                        FROM sg_webhook_event WHERE evidence_id IN (SELECT evidence_id FROM vk_wh_ids)""").fetchone()
    extra = _rows(con, f"""SELECT k AS key, count(*) AS events FROM
                              (SELECT unnest(extra_keys) AS k FROM sg_webhook_event
                               WHERE evidence_id IN (SELECT evidence_id FROM vk_wh_ids))
                           GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT {SHOWN}""")
    extra_total = con.execute("""SELECT count(DISTINCT k) FROM (SELECT unnest(extra_keys) AS k FROM sg_webhook_event
                                     WHERE evidence_id IN (SELECT evidence_id FROM vk_wh_ids))""").fetchone()[0]
    for x in extra:
        x["key"] = show(x["key"], NAME_SHOWN)
    rejects = _rows(con, """SELECT reason, count(*) AS records, min(evidence_id) AS first_evidence,
                                   min(json_pointer) AS first_pointer FROM sg_webhook_reject
                            WHERE evidence_id IN (SELECT evidence_id FROM vk_wh_ids) GROUP BY 1 ORDER BY 2 DESC, 1""")
    reject_rows = _rows(con, f"""SELECT evidence_id, batch_index, json_pointer, reason FROM sg_webhook_reject
                                 WHERE evidence_id IN (SELECT evidence_id FROM vk_wh_ids)
                                 ORDER BY evidence_id, batch_index, json_pointer LIMIT {SHOWN}""")
    unparsed = sum(int(e.get("ts_unparsed") or 0) for e in ents)
    implausible = sum(int(e.get("ts_implausible") or 0) for e in ents)
    assumed = sum(int(e.get("ts_assumed_tz") or 0) for e in ents)
    zones = sorted({e.get("assume_tz") or "UTC" for e in ents if e.get("ts_assumed_tz")})
    from valkyrie_ir.sendgrid.analyze import _parse_iso_us as t
    signed_before = sum(1 for r in rows if r["signed_utc"] and r["last_event_utc"]
                        and t(r["signed_utc"]) < t(r["last_event_utc"]))
    signed_late = sum(1 for r in rows if r["signed_utc"] and r["first_event_utc"]
                      and (t(r["signed_utc"]) - t(r["first_event_utc"])).total_seconds() > I.LATE_AFTER_S)
    per = _per_evidence(rows)
    no_time = dict(con.execute("""SELECT evidence_id, count(*) FROM sg_webhook_event WHERE ts_utc IS NULL
                                  AND evidence_id IN (SELECT evidence_id FROM vk_wh_ids) GROUP BY 1""").fetchall())
    for g in per:
        g["events_without_usable_time"] = no_time.get(g["evidence_id"], 0)
    # Text given at intake or read from a request, as the reports show it.
    for r in rows:
        for k in ("webhook_id", "key_webhook_id", "webhook", "key_source", "signature_reason", "ts_header",
                  "content_type", "user_agent", "received_raw"):
            r[k] = show(r[k])
    for g in per:
        g["key_sources"] = sorted({show(x) for x in g["key_sources"]})
        g["webhooks"] = sorted({show(x) for x in g["webhooks"]})
    block = {
        "evidence": [e["evidence_id"] for e in ents],
        "batches_total": len(rows),
        "events_total": sum(r["events"] or 0 for r in rows),
        "events_kept": con.execute("SELECT count(*) FROM vk_wh_kept").fetchone()[0],
        "forms": dict(forms),
        "states": {s: states[s] for s in I.STATES if states[s]},
        "checked_at_report": sum(1 for r in rows if r["checked"] == "report"),
        "events_unverified": int(unverified),
        "batches_unsigned_where_expected": len(unsigned),
        "events_in_batches_unsigned_where_expected": sum(r["events"] or 0 for r in unsigned),
        "batches_without_events": sum(g["batches_without_events"] for g in per),
        "batches_with_authorization": sum(g["with_authorization"] for g in per),
        "batches_with_header_names_not_kept": sum(g["with_header_names_not_kept"] for g in per),
        "per_evidence": per,
        "batch_rows": rows,
        "event_types": types,
        "names_not_event_types": other_names,
        "duplicates": dups,
        "overlap": overlap,
        "ts_forms": json.loads(ts[0]) if ts[0] else {},
        "ts_unparsed": unparsed,
        "ts_implausible": implausible,
        "events_without_usable_time": int(ts[3] or 0),
        "ts_assumed_tz": assumed,
        "ts_assumed_zones": zones,
        "capitalized_events": ts[1],
        "events_with_extra_keys": ts[2],
        "extra_keys": extra,
        "extra_keys_total": int(extra_total or 0),
        "rejected": rejects,
        "rejected_total": sum(r["records"] for r in rejects),
        "rejected_examples": reject_rows,
        "signed_before_an_event": signed_before,
        "signed_over_25h_after_an_event": signed_late,
        "settings_conflicts": sum(1 for r in types if r.get("settings_conflict")),
        "values_withheld": 0,
        "has_content": True,
    }
    block["cannot_see"] = _cannot_see(block, types)
    block["values_withheld"] = show.withheld
    block["headline_items"] = _headline(block)
    return block


def reject_reasons(rejected: list[dict]) -> str:
    """Every reason with its count ('2 an object without ...; 1 a key given twice')."""
    return "; ".join(f"{r['records']:,} {r['reason']}" for r in rejected)


def _headline(b: dict) -> list[dict]:
    out = []

    def add(text: str, attention: bool = True) -> None:
        out.append({"text": text, "attention": attention})
    st = b["states"]
    if st.get("invalid"):
        add(f"Event Webhook: {st['invalid']:,} batch(es) do not verify although their bodies have the form SendGrid "
            f"signs: the body or the timestamp differs from what was signed, another key signed them (a rotated "
            f"key, another webhook), or SendGrid did not send them (§3).")
    if st.get("does not verify"):
        add(f"Event Webhook: {st['does not verify']:,} batch(es) do not verify and their bodies are not in the form "
            f"SendGrid signs: they were probably re-encoded after receipt, so these are not the bytes SendGrid signed "
            f"(§3).")
    if st.get("not checked"):
        add(f"Event Webhook: {st['not checked']:,} batch(es) were not checked: no verification key for them is in "
            f"the case. Add the verification key with --public-key-file or a configuration snapshot of the webhook "
            f"settings (§3).")
    if b["batches_unsigned_where_expected"]:
        add(f"Event Webhook: {b['batches_unsigned_where_expected']:,} batch(es) holding "
            f"{b['events_in_batches_unsigned_where_expected']:,} event(s) carry no signature that can be checked (no "
            f"request headers, a signature header missing or malformed) although one is expected: a verification key "
            f"for their webhook is in the case, or other batches of the same file carry signatures. Nothing shows "
            f"that SendGrid sent them (§3).")
    if st.get("not checkable"):
        add(f"Event Webhook: {st['not checkable']:,} batch(es) cannot be checked (no raw body, a signature header "
            f"missing or malformed, or a POST that is not an array of events; §3 gives the reasons).", False)
    if b["events_unverified"]:
        add(f"Event Webhook: {b['events_unverified']:,} of the {b['events_kept']:,} event(s) analyzed are unverified: "
            f"they come from batches without a valid signature, so nothing in the evidence shows that SendGrid sent "
            f"them as they are (§3).", False)
    if st.get("valid"):
        add(f"Event Webhook: {st['valid']:,} batch(es) have a valid signature: the verification key named for each "
            f"signed its bytes with its timestamp. That does not show when the endpoint received them (§3).", False)
    d = b["duplicates"]
    if d["differing_copies"]:
        add(f"Event Webhook: {d['differing_copies']:,} copies of an event (same sg_event_id, event, message, "
            f"recipient and second) differ from the copy analyzed in other fields. The copy analyzed is one from a "
            f"batch whose signature was valid at intake when there is one, else the first: "
            f"{d['differing_copies_kept_valid']:,} of them were left out for a copy from a batch with a valid "
            f"signature, and for the other {d['differing_copies'] - d['differing_copies_kept_valid']:,} the copy "
            f"analyzed is unverified. webhook_duplicates.csv lists both copies with the signature state of each.")
    if d["differing_copies_valid_left_out"]:
        add(f"Event Webhook: {d['differing_copies_valid_left_out']:,} of those copies come from a batch whose "
            f"signature is valid in this report (checked with a key that was not in the case at their intake) and "
            f"were left out for a copy that is not: read them in webhook_duplicates.csv, or intake the batches "
            f"into a new case after the configuration snapshot that holds the key.")
    if d["ids_on_different_events"]:
        add(f"Event Webhook: {d['ids_on_different_events']:,} sg_event_id value(s) are on events that differ in "
            f"event, message, recipient or time ({d['events_with_shared_id']:,} events); they are not merged.", False)
    if b["signed_before_an_event"] or b["signed_over_25h_after_an_event"]:
        add(f"Event Webhook: {b['signed_before_an_event']:,} batch(es) were signed before one of their events and "
            f"{b['signed_over_25h_after_an_event']:,} more than 25 hours after one (SendGrid retries for up to 24 "
            f"hours after an event).", False)
    if b["settings_conflicts"]:
        add(f"Event Webhook: {b['settings_conflicts']:,} event type(s) of a webhook have events in its batches "
            f"although the snapshot of its settings nearest in time says it does not send them: {CONFLICT} (§3).")
    if b["rejected"]:
        add(f"Event Webhook: {b['rejected_total']:,} record(s) could not be stored and are in no count "
            f"({reject_reasons(b['rejected'])}); §3 lists them.")
    if b["ts_assumed_tz"]:
        add(f"Event Webhook: {b['ts_assumed_tz']:,} event time(s) are text without a time zone and were read as "
            f"{', '.join(b['ts_assumed_zones'])}; SendGrid writes Unix times, so these events were re-encoded after "
            f"receipt: confirm the zone the receiver wrote (§3).", False)
    if b["ts_unparsed"] or b["ts_implausible"]:
        add(f"Event Webhook: {b['ts_unparsed'] + b['ts_implausible']:,} event(s) have no usable timestamp "
            f"({b['ts_unparsed']:,} unparsed, {b['ts_implausible']:,} implausible) and are left out of every "
            f"time-based result.")
    if b["batches_with_authorization"]:
        add(f"Event Webhook: {b['batches_with_authorization']:,} POST(s) were saved with an Authorization request "
            f"header. Its value is not kept in the store or in any output, and it is still in the evidence file: "
            f"treat that file as holding a credential of the endpoint.", False)
    if b["values_withheld"]:
        add(f"Event Webhook: {b['values_withheld']:,} value(s) given at intake or read from a request (a webhook ID, "
            f"a key source or snapshot label, a header value, an event or key name) hold a recipient address and are "
            f"shown as '<withheld: holds a recipient address>'.", False)
    return out


def _cannot_see(b: dict, types: list[dict]) -> list[str]:
    """What the batches cannot show. Counts and SendGrid's event type names only: webhook IDs and snapshot labels
    (text given at intake) are in §3 of the full report, not here, since these lines are also in the shareable
    report."""
    out = [
        "Event Webhook: events from before the webhook was configured or while it was disabled, and events of types "
        "it was not set to send; SendGrid does not replay them.",
        "Event Webhook: deliveries the endpoint refused or did not answer (SendGrid retries for up to 24 hours after "
        "the event, then drops them) and anything the endpoint did not keep.",
        "Event Webhook: the API key and the client IP of a send (webhook events carry neither).",
        "Event Webhook: when a batch was received; a valid signature shows only that the verification key signed its "
        "bytes with its timestamp.",
    ]
    off = [r for r in types if r.get("not_sent")]
    if off:
        names = sorted({r["event"] for r in off})
        whs = len({r["webhook"] for r in off})
        out.append(f"Event Webhook: events of the type(s) {', '.join(names)}, which the snapshot of the settings "
                   f"nearest in time says {'a webhook' if whs == 1 else f'{whs:,} webhooks'} of the batches did not "
                   f"send ({len(off):,} type(s) and webhook(s) in all; the full report lists them in its section "
                   f"3): such events are not in the batches whatever happened.")
    return out
