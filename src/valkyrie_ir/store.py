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


def all_tables() -> tuple[str, ...]:
    """TABLES and the tables each pack creates (valkyrie_ir.registry)."""
    from valkyrie_ir import registry
    return TABLES + tuple(t for t in registry.tables() if t not in TABLES)


def has_table(con, name: str) -> bool:
    """Whether the store holds table ``name`` (a store written before a source module existed lacks its tables)."""
    return bool(con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = ? "
                            "AND table_schema = 'main'", [name]).fetchone()[0])


def existing_tables(con) -> set[str]:
    """The tables the store holds (one query, for code that would otherwise call has_table for each table)."""
    return {r[0] for r in con.execute("SELECT table_name FROM information_schema.tables "
                                      "WHERE table_schema = 'main'").fetchall()}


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


def pack_schema(pack_id: str) -> str:
    """The CREATE TABLE IF NOT EXISTS statements of every table of pack ``pack_id``: for the SendGrid pack, SCHEMA
    (the activity and statistics tables) and the tables of its modules, the set valkyrie-ir 0.2.0.dev1 created in
    every store."""
    from valkyrie_ir import registry
    pack = next((p for p in registry.PACKS if p.pack_id == pack_id), None)
    if pack is None:
        raise ValueError(f"no pack {pack_id!r} is registered")
    parts = [SCHEMA] if pack_id == "sendgrid" else []
    extra = registry.pack_module(pack).schema()
    if extra:
        parts.append(extra)
    return "\n".join(parts)


def ensure_tables(con, source_type: str) -> list[str]:
    """Create the tables of the pack that source type ``source_type`` belongs to, those the store does not hold yet,
    and return their names. Intake calls it before it reads a file; no other command creates a table, so a case
    with no intake of a pack has none of its tables. A pack's tables are created together (K4: the first SendGrid
    intake creates every SendGrid table, as 0.2.0.dev1 did, whose 'verify' reads sg_event in every store)."""
    from valkyrie_ir import registry
    pack = registry.pack_of(source_type)
    if pack is None:
        raise ValueError(f"no pack registers the source type {source_type!r}")
    before = existing_tables(con)
    con.execute(pack_schema(pack.pack_id))
    return sorted(existing_tables(con) - before)


def connect_memory(case: Case) -> duckdb.DuckDBPyConnection:
    """An in-memory store holding the empty SendGrid tables, for a report on a case that has no evidence store
    (nothing was taken in): the report reads the same empty tables as from a store, and no file is created."""
    con = duckdb.connect(":memory:")
    con.execute(pack_schema("sendgrid"))
    _settings(con, case)
    return con


def connect(case: Case, read_only: bool = False) -> duckdb.DuckDBPyConnection:
    """Open the evidence store of ``case``. A read-write connection creates the file when there is none, but no
    table: intake creates the tables of the source type it reads (ensure_tables)."""
    path = case.db_path
    if read_only:
        if not path.exists():
            raise FileNotFoundError(f"no evidence store yet at {path}; run 'valkyrie-ir intake' first")
        con = duckdb.connect(str(path), read_only=True)
    else:
        case.guard_output(path)
        case.guard_output(path.with_name(path.name + ".wal"))
        con = duckdb.connect(str(path))
    _settings(con, case)
    return con


def _settings(con, case: Case) -> None:
    con.execute("SET TimeZone = 'UTC'")
    con.execute(f"SET memory_limit = '{_memory_limit()}'")
    con.execute(f"SET threads = {max(1, min(os.cpu_count() or 1, int(os.environ.get('VALKYRIE_THREADS', '64'))))}")
    tmp = case.guard_output(case.analysis_dir / "duckdb_tmp")
    con.execute("SET temp_directory = ?", [str(tmp)])


def orphan_rows(con, parsed_ids) -> dict[str, dict[int, int]]:
    """Rows per table for evidence ids that are not parsed evidence in the manifest (left by an interrupted or
    failed intake): {table: {evidence_id: rows}}."""
    keep = {int(i) for i in parsed_ids}
    out: dict[str, dict[int, int]] = {}
    have = existing_tables(con)
    for table in all_tables():
        if table not in have:
            continue
        rows = {eid: n for eid, n in con.execute(f"SELECT evidence_id, count(*) FROM {table} GROUP BY 1").fetchall()
                if eid not in keep}
        if rows:
            out[table] = rows
    return out


def misplaced_rows(con, entries) -> dict[str, dict[int, int]]:
    """Rows per table under parsed evidence whose source type never writes that table (for example sg_event rows
    under a Stats API entry): no intake writes them, so the store was changed after intake. {table: {evidence_id:
    rows}}. ``entries`` are the parsed evidence entries of the manifest."""
    from valkyrie_ir import registry
    owner = {int(e["evidence_id"]): e.get("source_type") or "" for e in entries}
    out: dict[str, dict[int, int]] = {}
    have = existing_tables(con)
    for table in all_tables():
        if table not in have:
            continue
        rows = {eid: n for eid, n in con.execute(f"SELECT evidence_id, count(*) FROM {table} GROUP BY 1").fetchall()
                if eid in owner and table not in registry.tables_written(owner[eid])}
        if rows:
            out[table] = rows
    return out


def misplaced_problems(con, entries) -> list[str]:
    """misplaced_rows as problem statements, for 'verify' and the report's store check."""
    owner = {int(e["evidence_id"]): e.get("source_type") for e in entries}
    return [f"{n:,} {table} row(s) for evidence {eid} ({owner[eid]}), whose intake never writes that table: the "
            f"store was changed after intake"
            for table, rows in misplaced_rows(con, entries).items() for eid, n in sorted(rows.items())]


def remove_orphan_rows(con, parsed_ids) -> dict[str, dict[int, int]]:
    """Delete the rows :func:`orphan_rows` finds and return what was deleted. Rows of parsed evidence are never
    touched."""
    found = orphan_rows(con, parsed_ids)
    for table, rows in found.items():
        ids = ",".join(str(int(i)) for i in rows)
        con.execute(f"DELETE FROM {table} WHERE evidence_id IN ({ids})")
    return found
