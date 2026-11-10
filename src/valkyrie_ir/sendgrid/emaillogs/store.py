"""The store tables of the Email Logs pack, and the SQL that derives their fields from a stored record.

``message_fields`` and ``event_fields`` give each stored field as one SQL expression over the record's canonical
JSON (``raw``). Intake uses them to store the fields and ``verify`` to check them, so both read a record the same
way. DuckDB writes a JSON number in its own form (``1.50`` as ``1.5``, ``-0`` as ``0``), so the text of a number
that a field reads is passed next to the record (``number_texts``, taken from the record as the reader decoded it):
a field that holds a number keeps it as written.
"""

import json

from valkyrie_ir.sendgrid.emaillogs.reader import Num

TABLES = ("sg_logs_response", "sg_logs_message", "sg_logs_event", "sg_logs_reject")
RECORD_TABLES = (("sg_logs_message", "raw"), ("sg_logs_event", "raw"))
SCHEMA = """
CREATE TABLE IF NOT EXISTS sg_logs_response (
    evidence_id INTEGER NOT NULL,
    response_index INTEGER NOT NULL,      -- 1-based place of the response in the file
    kind VARCHAR NOT NULL,                -- search, detail or error (a failed response)
    byte_offset BIGINT,                   -- of the response's bytes in the (decompressed) file
    byte_length BIGINT,
    response_sha256 VARCHAR,              -- of those bytes
    http_status INTEGER,                  -- from the headers file; NULL when none is kept
    date_raw VARCHAR,                     -- the Date header as written
    date_utc TIMESTAMP,
    ratelimit JSON,                       -- X-RateLimit-* headers, verbatim
    header_names JSON,                    -- the name of every header of the response (no other value is kept)
    request_line VARCHAR,                 -- from the request file or --request
    subuser_id VARCHAR,                   -- '' the parent account; NULL not recorded
    query_state VARCHAR,                  -- read, not recorded or not understood; NULL for a response of no search
    window_lo_utc TIMESTAMP,
    window_lo_incl BOOLEAN,
    window_hi_utc TIMESTAMP,
    window_hi_incl BOOLEAN,
    statuses VARCHAR[],                   -- the status set of the query; NULL every status, [] no status
    other_filters INTEGER,                -- the number of the query's other conditions
    limit_value BIGINT,
    limit_state VARCHAR,                  -- read, default, above the documented maximum or not understood
    messages INTEGER,                     -- elements of 'messages' in a search response
    full_page BOOLEAN,                    -- as many messages as the limit (at most 1,000): possibly truncated
    detail_message_id VARCHAR,
    events INTEGER,                       -- elements of 'events' in a message detail
    events_at_cap BOOLEAN,                -- 100 events, the most a detail returns
    has_received BOOLEAN,                 -- a received event of the detail is stored
    has_processed BOOLEAN,
    records_rejected INTEGER NOT NULL,
    error_message VARCHAR,                -- of a failed response: cut, every e-mail address replaced with <email>
    request_mismatch VARCHAR              -- why its request line or body is not that of its request; NULL when it is
);
CREATE TABLE IF NOT EXISTS sg_logs_message (
    evidence_id INTEGER NOT NULL,
    ordinal BIGINT NOT NULL,              -- record number in the file, across message and event records
    record_id VARCHAR NOT NULL,
    row_sha256 VARCHAR NOT NULL,          -- SHA-256 of raw
    json_pointer VARCHAR NOT NULL,        -- '#3/messages/17': the 18th message of the third response
    response_index INTEGER NOT NULL,
    kind VARCHAR NOT NULL,                -- search (a search's message summary) or detail (a detail's own fields)
    sg_message_id VARCHAR,
    to_email VARCHAR,
    from_email VARCHAR,
    subject VARCHAR,
    status VARCHAR,
    reason VARCHAR,
    created_raw VARCHAR,                  -- sg_message_id_created_at as written
    created_utc TIMESTAMP,
    created_assumed_tz BOOLEAN,           -- written without a zone and read in --assume-tz
    api_key_id VARCHAR,
    client_ip VARCHAR,
    outbound_ip VARCHAR,
    outbound_ip_type VARCHAR,
    template_id VARCHAR,
    asm_group_id VARCHAR,
    category VARCHAR,
    raw JSON NOT NULL                     -- the record in canonical JSON (a detail without its events)
);
CREATE TABLE IF NOT EXISTS sg_logs_event (
    evidence_id INTEGER NOT NULL,
    ordinal BIGINT NOT NULL,
    record_id VARCHAR NOT NULL,
    row_sha256 VARCHAR NOT NULL,
    json_pointer VARCHAR NOT NULL,
    response_index INTEGER NOT NULL,
    message_ordinal BIGINT NOT NULL,      -- the detail's message record
    sg_message_id VARCHAR,                -- the detail's
    event VARCHAR,
    ts_raw VARCHAR,
    ts_utc TIMESTAMP,
    ts_precision VARCHAR,
    email VARCHAR,
    sg_event_id VARCHAR,
    recv_msgid VARCHAR,                   -- received events: the send request's ID
    client_ip VARCHAR,
    useragent VARCHAR,
    protocol VARCHAR,
    recipient_count BIGINT,
    size BIGINT,
    api_key_id VARCHAR,                   -- NULL: the event has no api_key_id; '': it has an empty one
    api_version VARCHAR,
    ip VARCHAR,
    reason VARCHAR,
    response VARCHAR,
    url VARCHAR,
    category VARCHAR,
    raw JSON NOT NULL
);
CREATE TABLE IF NOT EXISTS sg_logs_reject (
    evidence_id INTEGER NOT NULL,
    response_index INTEGER NOT NULL,
    json_pointer VARCHAR NOT NULL,
    kind VARCHAR NOT NULL,                -- message or event
    reason VARCHAR NOT NULL
);
"""

# The top-level keys a field reads as text or as a number.
MESSAGE_KEYS = ("sg_message_id", "to_email", "from_email", "subject", "status", "reason", "sg_message_id_created_at",
                "api_key_id", "client_ip", "outbound_ip", "outbound_ip_type", "template_id", "asm_group_id")
EVENT_KEYS = ("event", "timestamp", "email", "sg_event_id", "recv_msgid", "client_ip", "useragent", "protocol",
              "recipient_count", "size", "api_key_id", "api_version", "ip", "reason", "response", "url")
_KEYS = tuple(dict.fromkeys(MESSAGE_KEYS + EVENT_KEYS))
_NOT_NUMBER = "('VARCHAR', 'NULL', 'BOOLEAN', 'OBJECT', 'ARRAY')"


def _path(key: str) -> str:
    return "'$.\"" + key + "\"'"


def number_texts(record) -> str | None:
    """The numbers a field reads from ``record``, as written: a JSON object {key: text}, or None when it holds none."""
    if not isinstance(record, dict):
        return None
    out = {k: str.__str__(record[k]) for k in _KEYS if type(record.get(k)) is Num}
    return json.dumps(out, sort_keys=True) if out else None


def number_candidates_sql(raw: str) -> str:
    """SQL: the stored record ``raw`` holds a number under a key a field reads."""
    return "(" + " OR ".join(f"coalesce(json_type({raw}, {_path(k)}) NOT IN {_NOT_NUMBER}, false)" for k in _KEYS) + ")"


def text_sql(raw: str, n: str, key: str) -> str:
    """The text of top-level ``key``: a string as it is, a number as written (from the number texts ``n``); NULL
    when the key is absent or holds null, true, false, an object or an array."""
    p = _path(key)
    return f"(CASE WHEN json_type({raw}, {p}) = 'VARCHAR' THEN {raw}->>{p} ELSE ({n})->>{p} END)"


def _int_sql(raw: str, n: str, key: str) -> str:
    p = _path(key)
    return (f"(CASE WHEN regexp_full_match(({n})->>{p}, '[0-9]{{1,18}}') THEN CAST(({n})->>{p} AS BIGINT) END)")


def _category_sql(raw: str) -> str:
    """The categories as every source writes them: the array as compact JSON, a single string s as ["s"]."""
    p = _path("category")
    return (f"(CASE json_type({raw}, {p}) WHEN 'ARRAY' THEN CAST(json({raw}->{p}) AS VARCHAR) "
            f"WHEN 'VARCHAR' THEN CASE WHEN {raw}->>{p} = '' THEN '' ELSE CAST(to_json([{raw}->>{p}]) AS VARCHAR) END "
            f"END)")


def _bounded(e: str, lo: str, hi: str) -> str:
    return f"(CASE WHEN ({e}) >= TIMESTAMP '{lo}' AND ({e}) < TIMESTAMP '{hi}' THEN ({e}) END)"


def message_fields(tz: str, lo: str, hi: str, raw: str = "raw", n: str = "nums") -> dict[str, str]:
    """Column -> SQL of every derived field of sg_logs_message. ``tz`` is the zone a creation time without one is
    read in; a time outside [lo, hi) (the plausible range recorded at intake) is stored without a usable time."""
    from valkyrie_ir.sendgrid.ingest import ts_assumed_sql, ts_parse_sql
    t = lambda k: text_sql(raw, n, k)   # noqa: E731
    created = t("sg_message_id_created_at")
    ts = _bounded(ts_parse_sql(created, tz), lo, hi)
    return {
        "sg_message_id": f"trim({t('sg_message_id')})",
        "to_email": f"lower(trim({t('to_email')}))",
        "from_email": t("from_email"),
        "subject": t("subject"),
        "status": f"lower(trim({t('status')}))",
        "reason": t("reason"),
        "created_raw": created,
        "created_utc": ts,
        "created_assumed_tz": ts_assumed_sql(created, ts),
        "api_key_id": f"trim({t('api_key_id')})",
        "client_ip": f"trim({t('client_ip')})",
        "outbound_ip": f"trim({t('outbound_ip')})",
        "outbound_ip_type": f"trim({t('outbound_ip_type')})",
        "template_id": f"trim({t('template_id')})",
        "asm_group_id": f"trim({t('asm_group_id')})",
        "category": _category_sql(raw),
    }


def event_fields(lo: str, hi: str, message_id: str, raw: str = "raw", n: str = "nums") -> dict[str, str]:
    """Column -> SQL of every derived field of sg_logs_event; ``message_id`` is the SQL of the detail's message ID.
    An event's timestamp is a Unix time; it is read as the activity exports' timestamps are."""
    from valkyrie_ir.sendgrid.ingest import ts_parse_sql, ts_precision_sql
    t = lambda k: text_sql(raw, n, k)   # noqa: E731
    tsr = t("timestamp")
    ts = _bounded(ts_parse_sql(tsr, "UTC"), lo, hi)
    return {
        "sg_message_id": message_id,
        "event": f"lower(trim({t('event')}))",
        "ts_raw": tsr,
        "ts_utc": ts,
        "ts_precision": ts_precision_sql(tsr, ts),
        "email": f"lower(trim({t('email')}))",
        "sg_event_id": f"trim({t('sg_event_id')})",
        "recv_msgid": f"trim({t('recv_msgid')})",
        "client_ip": f"trim({t('client_ip')})",
        "useragent": t("useragent"),
        "protocol": f"trim({t('protocol')})",
        "recipient_count": _int_sql(raw, n, "recipient_count"),
        "size": _int_sql(raw, n, "size"),
        "api_key_id": f"trim({t('api_key_id')})",
        "api_version": f"trim({t('api_version')})",
        "ip": f"trim({t('ip')})",
        "reason": t("reason"),
        "response": t("response"),
        "url": t("url"),
        "category": _category_sql(raw),
    }
