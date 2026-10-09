"""The per-case DuckDB evidence store (derived and rebuildable from the hashed exports)."""

import duckdb

from valkyrie_ir.case import Case

SCHEMA = """
CREATE TABLE IF NOT EXISTS sg_event (
    evidence_id      INTEGER NOT NULL,
    ordinal          BIGINT  NOT NULL,   -- 1-based index among the records DuckDB parsed, in file order
    record_id        VARCHAR NOT NULL,   -- sha256(evidence_sha256 || ':' || ordinal)
    row_sha256       VARCHAR NOT NULL,   -- sha256 of the record's verbatim field values as JSON, in file column order
    ts_raw           VARCHAR,
    ts_utc           TIMESTAMP,          -- UTC; NULL when ts_raw could not be parsed
    ts_precision     VARCHAR,            -- s | ms | subsecond | minute | day
    ts_assumed_tz    BOOLEAN,            -- true when ts_raw had no offset and a time zone was assumed
    event            VARCHAR,
    message_id       VARCHAR,
    msg_root         VARCHAR,            -- message_id up to the first '.', a heuristic request key
    recv_message_id  VARCHAR,
    api_key_id       VARCHAR,
    credential_id    VARCHAR,
    email            VARCHAR,            -- recipient, lower-cased and trimmed
    email_domain     VARCHAR,
    from_addr        VARCHAR,
    subject          VARCHAR,
    originating_ip   VARCHAR,
    outbound_ip      VARCHAR,
    outbound_ip_type VARCHAR,
    reason           VARCHAR,
    url              VARCHAR,
    url_domain       VARCHAR,
    mx               VARCHAR,
    attempt          VARCHAR,
    asm_group_id     VARCHAR,
    template_id      VARCHAR,
    category         VARCHAR,
    subuser          VARCHAR,
    user_agent       VARCHAR,
    raw              JSON                -- every column of the record, verbatim
);
CREATE TABLE IF NOT EXISTS sg_reject (
    evidence_id   INTEGER,
    line          BIGINT,
    column_idx    BIGINT,
    column_name   VARCHAR,
    error_type    VARCHAR,
    error_message VARCHAR,
    csv_line      VARCHAR
);
CREATE TABLE IF NOT EXISTS sg_stats (
    evidence_id INTEGER,
    day         DATE,
    scope_type  VARCHAR,   -- global | subuser | other type reported by the API
    scope_name  VARCHAR,
    metric      VARCHAR,
    value       BIGINT
);
"""


def connect(case: Case, read_only: bool = False) -> duckdb.DuckDBPyConnection:
    path = case.db_path
    if read_only:
        if not path.exists():
            raise FileNotFoundError(f"no evidence store yet at {path}; run 'valkyrie-ir intake' first")
        con = duckdb.connect(str(path), read_only=True)
    else:
        case.guard_output(path)
        case.guard_output(path.with_name(path.name + ".wal"))
        con = duckdb.connect(str(path))
        con.execute(SCHEMA)
    con.execute("SET TimeZone = 'UTC'")
    tmp = case.guard_output(case.analysis_dir / "duckdb_tmp")
    con.execute("SET temp_directory = ?", [str(tmp)])
    return con
