"""The store tables of the account configuration pack.

``sg_cfg_response`` holds one row per API response of a snapshot file (its request, endpoint, HTTP status, Date
header, paging facts and the place and SHA-256 of its bytes), ``sg_cfg_object`` one row per configuration object
(its identity, the values the analysis reads in ``attrs``, its times, and the object as stored at intake in ``raw``)
and ``sg_cfg_reject`` the objects that could not be stored. ``raw`` holds every value of an object, personal data
and secrets among them: the reports read ``attrs`` and the times, and only the restricted folder reads ``raw``.
"""

TABLES = ("sg_cfg_response", "sg_cfg_object", "sg_cfg_reject")
RECORD_TABLES = (("sg_cfg_object", "raw"),)
TIME_COLUMNS = ("created_utc", "updated_utc", "first_utc", "last_utc", "expires_utc")
SCHEMA = """
CREATE TABLE IF NOT EXISTS sg_cfg_response (
    evidence_id INTEGER NOT NULL,
    response_index INTEGER NOT NULL,      -- 1-based place of the response in the file
    kind VARCHAR NOT NULL,                -- the endpoint's kind (catalog.ENDPOINTS)
    endpoint VARCHAR NOT NULL,            -- its path template ('/v3/api_keys/{api_key_id}')
    request_line VARCHAR NOT NULL,        -- 'GET URL', from the request file or --request
    host VARCHAR NOT NULL,
    region VARCHAR NOT NULL,              -- global (api.sendgrid.com) or eu (api.eu.sendgrid.com)
    path VARCHAR NOT NULL,                -- the path of the request URL
    query JSON,                           -- its query parameters ({name: value}; the last value of a repeated name)
    byte_offset BIGINT NOT NULL,          -- of the response's bytes in the (decompressed) file
    byte_length BIGINT NOT NULL,
    response_sha256 VARCHAR NOT NULL,     -- of those bytes
    http_status INTEGER,                  -- from the headers file; NULL when none is kept
    date_raw VARCHAR,                     -- the Date header as written
    date_utc TIMESTAMP,
    ratelimit JSON,                       -- X-RateLimit-* headers, verbatim
    header_names JSON,                    -- the name of every header of the response (no other value is kept)
    objects INTEGER,                      -- objects stored from the response; NULL for a failed response
    page JSON,                            -- paging facts (limit, offset, cursors, filters); NULL for a failed one
    failed BOOLEAN NOT NULL,              -- an error body, or an HTTP status of 400 or more
    error_message VARCHAR,                -- of a failed response: cut, e-mail-like text replaced with <email>
    records_rejected INTEGER NOT NULL,
    snapshot VARCHAR NOT NULL,            -- as given at intake (--snapshot, else the collection time)
    view VARCHAR NOT NULL,                -- 'parent account' or 'on-behalf-of NAME'
    collected_utc TIMESTAMP               -- --collected-utc at intake (the manifest holds the current value)
);
CREATE TABLE IF NOT EXISTS sg_cfg_object (
    evidence_id INTEGER NOT NULL,
    ordinal BIGINT NOT NULL,              -- record number in the file
    record_id VARCHAR NOT NULL,
    row_sha256 VARCHAR NOT NULL,          -- SHA-256 of raw
    json_pointer VARCHAR NOT NULL,        -- '#2/result/5': the sixth object of the second response
    response_index INTEGER NOT NULL,
    kind VARCHAR NOT NULL,
    object_key VARCHAR NOT NULL,          -- what identifies the object within its kind
    created_utc TIMESTAMP,
    updated_utc TIMESTAMP,
    first_utc TIMESTAMP,
    last_utc TIMESTAMP,
    expires_utc TIMESTAMP,
    time_basis VARCHAR NOT NULL,          -- how its times were read
    attrs JSON NOT NULL,                  -- the values the analysis reads (secrets and addresses as hashes)
    raw JSON NOT NULL                     -- the object in canonical JSON
);
CREATE TABLE IF NOT EXISTS sg_cfg_reject (
    evidence_id INTEGER NOT NULL,
    response_index INTEGER NOT NULL,
    json_pointer VARCHAR NOT NULL,
    kind VARCHAR NOT NULL,
    reason VARCHAR NOT NULL
);
"""
# (table, the manifest key that holds its number of rows for an evidence file)
TABLE_KEYS = (("sg_cfg_response", "responses"), ("sg_cfg_object", "records_parsed"),
              ("sg_cfg_reject", "records_rejected"))


def has_tables(con) -> bool:
    """Whether the store has the pack's tables (a case made by an earlier version has none until it is opened for
    writing)."""
    from valkyrie_ir import store
    have = store.existing_tables(con)
    return all(t in have for t in TABLES)


def check_store(con, entries: list[dict]) -> list[str]:
    """Differences between the rows of the pack's tables and the counts the manifest records for each evidence
    file."""
    ids = sorted(e["evidence_id"] for e in entries)
    if not ids:
        return []
    if not has_tables(con):
        return [f"evidence {', '.join(map(str, ids))}: the store has no account configuration tables"]
    out = []
    for table, key in TABLE_KEYS:
        have = dict(con.execute(f"SELECT evidence_id, count(*) FROM {table} GROUP BY 1").fetchall())
        for e in entries:
            n, want = have.get(e["evidence_id"], 0), int(e.get(key) or 0)
            if n != want:
                out.append(f"evidence {e['evidence_id']}: store has {n:,} {table} row(s), manifest says {want:,}")
    return out
