"""The store tables of the Event Webhook pack, and the SQL that derives an event's fields from its stored record.

``derive_sql`` gives every derived column of sg_webhook_event as SQL over the event's canonical JSON (``raw``).
Intake uses it to store the fields and ``verify`` to check them, so both read an event the same way. A field that
holds a JSON number is read as the store writes that number.
"""

from valkyrie_ir.sendgrid.activity_json import category_sql

TABLES = ("sg_webhook_batch", "sg_webhook_event", "sg_webhook_reject")
RECORD_TABLES = (("sg_webhook_event", "raw"),)
SCHEMA = """
CREATE TABLE IF NOT EXISTS sg_webhook_batch (
    evidence_id INTEGER NOT NULL,
    batch_index INTEGER NOT NULL,         -- 1-based: the POST body or logged POST in the file; 1 for events-only
    form VARCHAR NOT NULL,                -- raw-body, batch-log or events-only
    byte_start BIGINT NOT NULL,           -- the place of the batch in the (decompressed) file: the body, the
    byte_length BIGINT NOT NULL,          -- logged POST, or the whole file for events-only
    value_sha256 VARCHAR NOT NULL,        -- SHA-256 of those bytes
    body_bytes BIGINT,                    -- the request body: its length and SHA-256 (NULL: the body was not kept)
    body_sha256 VARCHAR,
    wire_format BOOLEAN,                  -- the body is in the form SendGrid signs (compact, '},\\r\\n{', ']\\r\\n')
    sorted_keys BOOLEAN,                  -- every event of the body gives its keys in sorted order
    webhook_id VARCHAR,                   -- --webhook-id or the logged POST's webhook_id; NULL: not recorded
    received_raw VARCHAR,                 -- a logged POST's received_utc as written
    received_utc TIMESTAMP,               -- read from it when it carries Z or an offset
    ts_header VARCHAR,                    -- X-Twilio-Email-Event-Webhook-Timestamp, verbatim (white space stripped)
    signature_header VARCHAR,             -- X-Twilio-Email-Event-Webhook-Signature, verbatim (white space stripped)
    signed_utc TIMESTAMP,                 -- the timestamp header as a time, when it is 10 ASCII digits
    content_type VARCHAR,                 -- the Content-Type and User-Agent request headers (cut at 200 characters)
    user_agent VARCHAR,
    header_names VARCHAR[],               -- the names of the request headers, at most 64 (no other value is kept)
    headers_total INTEGER,                -- how many headers the POST had; NULL: no headers were kept
    had_authorization BOOLEAN,            -- one of them, kept in header_names or not, was Authorization
    signature_state VARCHAR NOT NULL,     -- valid, invalid, does not verify, not checkable or not checked
    signature_reason VARCHAR NOT NULL,
    key_sha256 VARCHAR,                   -- of the key that verified it
    key_source VARCHAR,
    key_webhook_id VARCHAR,               -- the webhook of that key, when it came from a configuration snapshot
    keys_tried VARCHAR[],                 -- SHA-256 of every key tried, in order
    events INTEGER NOT NULL,              -- events stored
    events_rejected INTEGER NOT NULL,     -- records of the batch that could not be stored
    first_event_utc TIMESTAMP,
    last_event_utc TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sg_webhook_event (
    evidence_id INTEGER NOT NULL,
    ordinal BIGINT NOT NULL,              -- event number in the file
    record_id VARCHAR NOT NULL,
    row_sha256 VARCHAR NOT NULL,          -- SHA-256 of raw
    batch_index INTEGER NOT NULL,
    json_pointer VARCHAR NOT NULL,        -- '#3/5': element 5 (from 0) of the third body; '#3/body/5' in a logged POST
    event_index BIGINT NOT NULL,          -- its place in the batch, from 0
    ts_raw VARCHAR,                       -- timestamp as text (a number as the store writes it)
    ts_form VARCHAR NOT NULL,             -- unix seconds, unix milliseconds, number, unix time in a string, text, none
    ts_utc TIMESTAMP,
    ts_precision VARCHAR,
    ts_assumed_tz BOOLEAN,                -- text without a zone, read in --assume-tz
    event_raw VARCHAR,                    -- event as written
    event VARCHAR,                        -- in lower case, trimmed
    email VARCHAR,
    sg_event_id VARCHAR,
    sg_message_id VARCHAR,
    smtp_id VARCHAR,
    ip VARCHAR,
    useragent VARCHAR,
    url VARCHAR,
    reason VARCHAR,
    response VARCHAR,
    status VARCHAR,
    bounce_type VARCHAR,                  -- the 'type' field
    attempt VARCHAR,
    category VARCHAR,                     -- the categories as a JSON array, as the activity exports store them
    asm_group_id VARCHAR,
    template_id VARCHAR,                  -- template_id, else sg_template_id
    extra_keys VARCHAR[],                 -- top-level keys outside the documented event fields
    raw JSON NOT NULL                     -- the event in canonical JSON
);
CREATE TABLE IF NOT EXISTS sg_webhook_reject (
    evidence_id INTEGER NOT NULL,
    batch_index INTEGER NOT NULL,
    json_pointer VARCHAR NOT NULL,
    reason VARCHAR NOT NULL
);
"""

# The top-level keys of an event that SendGrid's Event Webhook reference documents (its property tables and
# examples). Any other top-level key is a custom or unique argument, or a field this version does
# not know; the two cannot be told apart, so it is kept verbatim in raw and listed in extra_keys.
KNOWN_KEYS = (
    "asm_group_id", "attempt", "bounce_classification", "category", "custom_args", "domain", "email", "event", "from",
    "ip", "marketing_campaign_id", "marketing_campaign_name", "marketing_campaign_split_id",
    "marketing_campaign_version", "mc_stats", "newsletter", "phase_id", "pool", "post_type", "reason", "response",
    "send_at", "sg_content_type", "sg_event_id", "sg_machine_open", "sg_message_id", "sg_template_id",
    "sg_template_name", "sg_user_id", "singlesend_id", "singlesend_name", "smtp-id", "status", "template_hash",
    "template_id", "template_version_id", "timestamp", "tls", "type", "unique_args", "url", "url_offset", "useragent",
)
# The event types whose 'ip' is SendGrid's outbound IP, and those whose 'useragent' is the recipient's client.
OUTBOUND_IP_EVENTS = ("processed", "dropped", "delivered", "deferred", "bounce")
RECIPIENT_UA_EVENTS = ("open", "click", "unsubscribe", "group_unsubscribe", "group_resubscribe")
# The derived columns of sg_webhook_event, in table order.
FIELDS = ("ts_raw", "ts_form", "ts_utc", "ts_precision", "ts_assumed_tz", "event_raw", "event", "email",
          "sg_event_id", "sg_message_id", "smtp_id", "ip", "useragent", "url", "reason", "response", "status",
          "bounce_type", "attempt", "category", "asm_group_id", "template_id", "extra_keys")
BATCH_COLS = ["evidence_id", "batch_index", "form", "byte_start", "byte_length", "value_sha256", "body_bytes",
              "body_sha256", "wire_format", "sorted_keys", "webhook_id", "received_raw", "ts_header",
              "signature_header", "signed_utc", "content_type", "user_agent", "header_names", "headers_total",
              "had_authorization", "signature_state", "signature_reason", "key_sha256", "key_source",
              "key_webhook_id", "keys_tried", "events", "events_rejected"]
BATCH_TYPES = {"evidence_id": "INTEGER", "batch_index": "INTEGER", "byte_start": "BIGINT", "byte_length": "BIGINT",
               "body_bytes": "BIGINT", "wire_format": "BOOLEAN", "sorted_keys": "BOOLEAN", "signed_utc": "TIMESTAMP",
               "header_names": "VARCHAR[]", "headers_total": "INTEGER", "had_authorization": "BOOLEAN",
               "keys_tried": "VARCHAR[]", "events": "INTEGER", "events_rejected": "INTEGER"}
# The key two copies of one event share: the same non-empty sg_event_id, event, message, recipient and second (the
# timestamp as written when it gives no usable time). NULL for an event without an sg_event_id. {e} is the table
# prefix ('e.' or '').
DEDUP_KEY = ("CASE WHEN coalesce({e}sg_event_id, '') <> '' THEN CAST(to_json([{e}sg_event_id, "
             "coalesce({e}event, ''), coalesce({e}sg_message_id, ''), coalesce({e}email, ''), "
             "coalesce(CAST(epoch_ms(date_trunc('second', {e}ts_utc)) AS VARCHAR), 't:' || coalesce({e}ts_raw, ''))"
             "]) AS VARCHAR) END")
# received_utc of a batch from received_raw: a time that carries Z or a numeric offset.
RECEIVED_SQL = ("CASE WHEN regexp_matches(trim({c}), '[0-9]{{2}}:[0-9]{{2}}(:[0-9]{{2}}([.,][0-9]+)?)?"
                "\\s*([Zz]|[+-][0-9]{{2}}(:?[0-9]{{2}})?)$') "
                "THEN CAST(try_cast(trim({c}) AS TIMESTAMPTZ) AS TIMESTAMP) END")
_NOT_TEXT = "('BOOLEAN', 'NULL', 'OBJECT', 'ARRAY')"


def _path(key: str) -> str:
    return "'$.\"" + key + "\"'"


def text_sql(key: str, raw: str = "raw") -> str:
    """The text of top-level ``key``: a string as it is, a number as the store writes it; NULL when the key is
    absent or holds null, true, false, an object or an array."""
    p = _path(key)
    return f"(CASE WHEN json_type({raw}, {p}) NOT IN {_NOT_TEXT} THEN {raw}->>{p} END)"


def _ts_form_sql() -> str:
    p = _path("timestamp")
    t = f"raw->>{p}"
    return (f"(CASE json_type(raw, {p}) "
            f"WHEN 'VARCHAR' THEN CASE WHEN regexp_full_match(trim({t}), '[0-9]+(\\.[0-9]+)?') "
            f"THEN 'unix time in a string' ELSE 'text' END "
            f"WHEN 'BIGINT' THEN CASE WHEN regexp_full_match({t}, '[0-9]{{13}}') THEN 'unix milliseconds' "
            f"WHEN regexp_full_match({t}, '[0-9]{{1,11}}') THEN 'unix seconds' ELSE 'number' END "
            f"WHEN 'UBIGINT' THEN CASE WHEN regexp_full_match({t}, '[0-9]{{13}}') THEN 'unix milliseconds' "
            f"WHEN regexp_full_match({t}, '[0-9]{{1,11}}') THEN 'unix seconds' ELSE 'number' END "
            f"WHEN 'DOUBLE' THEN 'number' WHEN 'HUGEINT' THEN 'number' ELSE 'none' END)")


def derive_sql(src: str, lo: str, hi: str, tz: str, fmt: str | None, keep: tuple[str, ...] = ()) -> str:
    """SELECT ordinal and every column in FIELDS from ``src`` (ordinal, raw). ``tz`` is the zone a time written as
    text without one is read in and ``fmt`` the --ts-format tried first; a time outside [lo, hi) (the plausible
    range recorded at intake) gives no usable time. ``keep`` names other columns of ``src`` to pass through, so that
    the rows need no join back to their source."""
    from valkyrie_ir.sendgrid.ingest import ts_assumed_sql, ts_parse_sql, ts_precision_sql
    t = text_sql
    known = ", ".join("'" + k + "'" for k in KNOWN_KEYS)
    parsed = ts_parse_sql("ts_raw", tz, fmt)
    ts = f"(CASE WHEN ({parsed}) >= TIMESTAMP '{lo}' AND ({parsed}) < TIMESTAMP '{hi}' THEN ({parsed}) END)"
    kept = "".join(", " + c for c in keep)
    inner = f"""
        SELECT ordinal, {t('timestamp')} AS ts_raw, {_ts_form_sql()} AS ts_form, {t('event')} AS event_raw,
               lower(trim({t('email')})) AS email, trim({t('sg_event_id')}) AS sg_event_id,
               trim({t('sg_message_id')}) AS sg_message_id, {t('smtp-id')} AS smtp_id, trim({t('ip')}) AS ip,
               {t('useragent')} AS useragent, {t('url')} AS url, {t('reason')} AS reason, {t('response')} AS response,
               {t('status')} AS status, {t('type')} AS bounce_type, {t('attempt')} AS attempt,
               {category_sql('category')} AS category, trim({t('asm_group_id')}) AS asm_group_id,
               coalesce(nullif(trim({t('template_id')}), ''), trim({t('sg_template_id')})) AS template_id,
               list_filter(json_keys(raw), k -> NOT list_contains([{known}], k)) AS extra_keys{kept}
        FROM ({src})"""
    return f"""
        SELECT ordinal, ts_raw, ts_form, {ts} AS ts_utc, {ts_precision_sql('ts_raw', ts, fmt)} AS ts_precision,
               {ts_assumed_sql('ts_raw', ts, fmt)} AS ts_assumed_tz, event_raw, lower(trim(event_raw)) AS event,
               email, sg_event_id, sg_message_id, smtp_id, ip, useragent, url, reason, response, status, bounce_type,
               attempt, category, asm_group_id, template_id, extra_keys{kept}
        FROM ({inner})"""
