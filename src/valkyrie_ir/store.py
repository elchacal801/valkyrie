"""The per-case DuckDB evidence store, derived from the hashed exports (re-intake the exports into a new case to
rebuild it)."""

import os
import re

import duckdb

from valkyrie_ir.case import Case

SCHEMA = """
CREATE TABLE IF NOT EXISTS sg_event (
    evidence_id      INTEGER NOT NULL,
    ordinal          BIGINT  NOT NULL,   -- parsed record number: 1-based, file order, counting parsed records only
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
    line          BIGINT,   -- physical line in the file where the record starts (header = line 1)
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
    value       BIGINT     -- one row per evidence, day, scope and metric: the highest value when a file repeats one
);
"""

TABLES = ("sg_event", "sg_reject", "sg_stats")


_LIMIT = re.compile(r"^[0-9]+(\.[0-9]+)?\s*(KB|MB|GB|TB|KiB|MiB|GiB|TiB)$", re.IGNORECASE)


def _memory_limit() -> str:
    env = os.environ.get("VALKYRIE_MEMORY_LIMIT")
    if env:
        if not _LIMIT.match(env.strip()):
            raise ValueError(f"VALKYRIE_MEMORY_LIMIT={env!r} is not a size such as 8GB")
        return env.strip()
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        return f"{max(1, int(total * 0.5 / 1024 ** 3))}GB"
    except (AttributeError, ValueError, OSError):  # pragma: no cover - non-POSIX
        return "4GB"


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
    con.execute(f"SET memory_limit = '{_memory_limit()}'")
    con.execute(f"SET threads = {max(1, min(os.cpu_count() or 1, int(os.environ.get('VALKYRIE_THREADS', '64'))))}")
    tmp = case.guard_output(case.analysis_dir / "duckdb_tmp")
    con.execute("SET temp_directory = ?", [str(tmp)])
    return con


def orphan_rows(con, parsed_ids) -> dict[str, dict[int, int]]:
    """Rows per table for evidence ids that are not parsed evidence in the manifest (left by an interrupted or
    failed intake): {table: {evidence_id: rows}}."""
    keep = {int(i) for i in parsed_ids}
    out: dict[str, dict[int, int]] = {}
    for table in TABLES:
        rows = {eid: n for eid, n in con.execute(f"SELECT evidence_id, count(*) FROM {table} GROUP BY 1").fetchall()
                if eid not in keep}
        if rows:
            out[table] = rows
    return out


def remove_orphan_rows(con, parsed_ids) -> dict[str, dict[int, int]]:
    """Delete the rows :func:`orphan_rows` finds and return what was deleted. Rows of parsed evidence are never
    touched."""
    found = orphan_rows(con, parsed_ids)
    for table, rows in found.items():
        ids = ",".join(str(int(i)) for i in rows)
        con.execute(f"DELETE FROM {table} WHERE evidence_id IN ({ids})")
    return found
