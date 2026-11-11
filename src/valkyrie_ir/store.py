"""The per-case DuckDB evidence store, derived from the hashed exports (re-intake the exports into a new case to
rebuild it).

Every connection is opened in one of three modes (MODES), and its configuration is locked once it is set:

- ``query`` (verify, the reports, show, the enrichment export, recipients): read-only;
- ``intake`` (intake, case repair): read-write;
- ``write-derived`` (enrichment import): read-write.

In every mode external access is off (``enable_external_access = false``): no file is read or written by SQL, no
database attached and no extension installed or loaded (autoinstall and autoload of known extensions and community
extensions are off too), except the files named in ``allowed_paths`` (read only) and the folders named in
``allowed_directories`` (read and write), which are set before external access is turned off. Intake names the files
it reads and its working and extraction folders (and, for a case whose path holds [ ] * ? { }, the folder of links
outside the case that it reads such files through and removes when it ends); verify names the activity exports it
reads again and its own temporary folder. No other connection names any: the SQL of the reports, show, the enrichment commands and
recipients reaches no file but the store and its temp directory (the restricted recipient files are written from
Python). DuckDB applies ``allowed_paths`` and ``allowed_directories`` only while external access is off.
"""

import os
import re

import duckdb

from valkyrie_ir.case import Case, CaseError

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


def _threads() -> int:
    env = os.environ.get("VALKYRIE_THREADS")
    if env is None:
        n = 64
    else:
        try:
            n = int(env.strip())
        except ValueError:
            raise ValueError(f"VALKYRIE_THREADS={env!r} is not a whole number such as 4") from None
    return max(1, min(os.cpu_count() or 1, n))


def resource_settings() -> tuple[str, int]:
    """(memory limit, threads) from VALKYRIE_MEMORY_LIMIT and VALKYRIE_THREADS, or the defaults. Raises ValueError
    for a value that is not a size or a whole number; every connection reads them before it opens, so that a bad
    value stops the command before a store file is created."""
    return _memory_limit(), _threads()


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


MODES = ("query", "intake", "write-derived")
# The settings every connection ends with, in this order; lock_configuration last.
LOCKED_SETTINGS = (("enable_external_access", "false"), ("autoinstall_known_extensions", "false"),
                   ("autoload_known_extensions", "false"), ("allow_community_extensions", "false"),
                   ("lock_configuration", "true"))


# The oldest DuckDB valkyrie-ir runs on (requirements.txt and pyproject.toml declare the same floor). DuckDB 1.4.0 to
# 1.4.3 sometimes return a GROUP BY group twice after a window aggregate, which wrote the folded row of the shareable
# organizations table twice.
MIN_DUCKDB = (1, 4, 4)


def duckdb_version(text: str | None = None) -> tuple[int, ...]:
    """The release numbers of a DuckDB version string ("1.5.0", "1.5.1.dev42"): the first three numbers."""
    parts = re.findall(r"\d+", duckdb.__version__ if text is None else text)[:3]
    return tuple(int(p) for p in parts)


# The first DuckDB release valkyrie-ir does not run on: the requirement files cap DuckDB below 2.
MAX_DUCKDB = (2,)

# A version string as PEP 440 defines it (the pattern of its appendix B, without the epoch, which DuckDB does not use).
_PEP440 = re.compile(r"""
    v?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?:[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>-(?P<post_n1>[0-9]+)|[-_.]?(?:post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?)?
    (?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?
    """, re.VERBOSE | re.IGNORECASE)
_PRE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def pep440_key(text: str) -> tuple | None:
    """A sort key that orders version strings as PEP 440 does (1.4.4.dev5 < 1.4.4a1 < 1.4.4rc1 < 1.4.4 <
    1.4.4.post1 < 1.5.1.dev42), or None when ``text`` is not a PEP 440 version. Local labels are ignored."""
    m = _PEP440.fullmatch(text.strip())
    if m is None:
        return None
    release = [int(x) for x in m["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    inf = float("inf")
    if m["pre_l"] is not None:
        pre = (_PRE[m["pre_l"].lower()], int(m["pre_n"] or 0))
    elif m["dev"] is not None and m["post"] is None:
        pre = (-1, 0)          # a dev build of a release comes before its pre-releases
    else:
        pre = (inf, 0)
    post = int(m["post_n1"] or m["post_n2"] or 0) if m["post"] is not None else -1
    dev = int(m["dev_n"] or 0) if m["dev"] is not None else inf
    return tuple(release), pre, post, dev


def check_duckdb() -> None:
    """Raise CaseError unless the installed DuckDB is MIN_DUCKDB or later and before MAX_DUCKDB, by PEP 440
    ordering: a pre-release or dev build of 1.4.4 is refused, and so is 2.0 with its pre-releases, as pip's
    duckdb>=1.4.4,<2 excludes them; a dev build of a later 1.x release passes. A version that is not PEP 440 is
    refused. main() calls it before any command runs; every connection calls it again before it opens."""
    found = getattr(duckdb, "__version__", None) or "unknown"
    key = pep440_key(found) if isinstance(found, str) else None
    need = ".".join(map(str, MIN_DUCKDB))
    if key is None or key < pep440_key(need):
        raise CaseError(f"DuckDB {found} is installed; valkyrie-ir needs DuckDB {need} or later "
                        f"(pip install 'duckdb>={need},<2')")
    if key[0] >= MAX_DUCKDB:
        raise CaseError(f"DuckDB {found} is installed; valkyrie-ir needs DuckDB {need} or later, before 2.0 "
                        f"(pip install 'duckdb>={need},<2')")


def connect_memory(case: Case) -> duckdb.DuckDBPyConnection:
    """An in-memory store holding the empty SendGrid tables (mode ``query``), for a report on a case that has no
    evidence store or no SendGrid table in it: the report reads the same empty tables as from a store, and no file
    is created."""
    check_duckdb()
    resources = resource_settings()
    con = duckdb.connect(":memory:")
    try:
        con.execute(pack_schema("sendgrid"))
        _settings(con, case, resources)
    except BaseException:
        con.close()
        raise
    return con


def connect(case: Case, read_only: bool = False, *, mode: str | None = None, allowed_paths=(),
            allowed_directories=()) -> duckdb.DuckDBPyConnection:
    """Open the evidence store of ``case`` in ``mode`` (MODES; by default ``query`` when ``read_only``, else
    ``write-derived``). A read-write connection creates the file when there is none, but no table: intake creates
    the tables of the source type it reads (ensure_tables). ``allowed_paths`` are files SQL may read and
    ``allowed_directories`` folders it may read and write; nothing else outside the store is reachable."""
    if mode is None:
        mode = "query" if read_only else "write-derived"
    if mode not in MODES:
        raise ValueError(f"unknown store connection mode {mode!r}")
    check_duckdb()
    resources = resource_settings()   # before the file is opened: a bad value creates no store
    path = case.db_path
    wal = path.with_name(path.name + ".wal")
    created = False
    if mode == "query":
        if not path.exists():
            raise FileNotFoundError(f"no evidence store yet at {path}; run 'valkyrie-ir intake' first")
        con = duckdb.connect(str(path), read_only=True)
    else:
        case.guard_output(path)
        case.guard_output(wal)
        created = not os.path.lexists(path) and not os.path.lexists(wal)
        con = duckdb.connect(str(path))
    try:
        _settings(con, case, resources, allowed_paths, allowed_directories)
    except BaseException:
        con.close()
        if created:   # a store this call created holds no table: leave none behind
            for p in (path, wal):
                try:
                    p.unlink()
                except FileNotFoundError:
                    pass
        raise
    return con


def _settings(con, case: Case, resources: tuple[str, int], allowed_paths=(), allowed_directories=()) -> None:
    """The connection settings, then external access off and the configuration locked (LOCKED_SETTINGS)."""
    memory, threads = resources
    con.execute("SET TimeZone = 'UTC'")
    con.execute(f"SET memory_limit = '{memory}'")
    con.execute(f"SET threads = {threads}")
    tmp = case.guard_output(case.analysis_dir / "duckdb_tmp")
    con.execute("SET temp_directory = ?", [str(tmp)])
    paths = sorted({str(p) for p in allowed_paths} | {os.path.realpath(p) for p in allowed_paths})
    if paths:
        con.execute("SET allowed_paths = ?", [paths])
    dirs = sorted({os.path.join(str(d), "") for d in allowed_directories}
                  | {os.path.join(os.path.realpath(d), "") for d in allowed_directories})
    if dirs:
        con.execute("SET allowed_directories = ?", [dirs])
    for name, value in LOCKED_SETTINGS:
        con.execute(f"SET {name} = {value}")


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
