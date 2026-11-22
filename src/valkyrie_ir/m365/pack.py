"""The Microsoft 365 pack: the pack interface the source-type registry reads (names, get, tables, schema,
tables_written), the intake reader of valkyrie_ir.intake (READER), what intake prints (intake_lines,
intake_warnings) and ``verify`` (verify_store), for ``--source m365-ual`` (valkyrie_ir.m365.ual), ``--source
entra-signins`` and ``--source entra-audit`` (valkyrie_ir.m365.entra, read by valkyrie_ir.m365.entra.intake).

**Tables** (prefix ``m365_``; each with ``evidence_id INTEGER NOT NULL``):

- ``m365_ual``: one row per UAL record copy, with the record contract (``ordinal`` from 1 in file order,
  ``record_id`` = sha256(evidence sha256 ':' ordinal), ``row_sha256`` = sha256 of ``raw``), the line it starts on,
  its part, the columns of valkyrie_ir.m365.ual.COLUMNS and ``raw`` (the row's cells by column name, canonical
  JSON). Every copy is stored: duplicates are removed only in the view.
- ``m365_signin`` and ``m365_dir_audit``: one row per sign-in or directory audit record of a Graph list, with the
  record contract, the line its response body starts on, the body's number (``page``) and the record's place in its
  value array (``page_index``), the columns of valkyrie_ir.m365.entra.COLUMNS and ``raw`` (the record as parsed,
  canonical JSON).
- ``m365_reject``: what is not a record: a UAL row with more or fewer cells than the header, or an element of a
  Graph value array that is not a JSON object, with its line.
- ``m365_field_stats``: per evidence entry, field and state, the count of records (valkyrie_ir.fields).
- ``m365_identity_obs``: the identity observations of each record (valkyrie_ir.identity).
- the view ``m365_ual_unique``: one row per UAL record, keyed by ``(organization_id, ual_id)``: the earliest copy in
  evidence order (lowest evidence_id, then ordinal), with ``copies``, the number of copies of that key in the store.
  A row without an ``Id`` (its ``AuditData`` did not parse, or holds no ``Id``) is never merged with another: it is
  its own row with ``copies`` 1. ``Id`` values are compared as written. The view is not a table: it holds no rows of
  its own, and ``store.all_tables`` does not list it.

**Intake.** Before any parser reads a file, valkyrie_ir.m365.recognize is asked whether its path names Hawk or
DFIR-O365RC output; such a file is recorded with role ``recognized``, its collector and the reason, and no row.
Rows are written to JSON Lines files in the case's working folder, at most BATCH_ROWS rows per file, and inserted
from them one file per statement (``Stage``), then the files are removed. A Graph ``auditLogQuery`` records list of one
body per line is read one body at a time (valkyrie_ir.m365.ual.GraphRecords), so neither its text nor its records
are held whole. The cap check runs over every row of the file before anything else is decided, and the entry records
``cap``, ``cap_state``, ``cap_basis`` and the qualifiers. The tenant check (valkyrie_ir.m365.tenant) runs after the
file is read and before any row is stored: a file it refuses leaves the case unchanged.
"""

import gzip
import hashlib
import json
import os
import zlib

from valkyrie_ir import fields, identity, registry
from valkyrie_ir.m365 import entra, recognize, snapshot, tenant, trace, ual
from valkyrie_ir.m365.ual import caps as ual_caps

PACK_ID = "m365"
UAL_SOURCE = "m365-ual"
TRACE_SOURCE = trace.SOURCE
TABLE = "m365_ual"
REJECT_TABLE = "m365_reject"
VIEW = "m365_ual_unique"
SIGNIN_TABLE = "m365_signin"
AUDIT_TABLE = "m365_dir_audit"
TRACE_TABLE = trace.TABLE
SNAPSHOT_SOURCE = snapshot.SOURCE
SNAP_TABLES = (snapshot.RESPONSE_TABLE, snapshot.OBJECT_TABLE, snapshot.REJECT_TABLE)
TABLES = (TABLE, REJECT_TABLE, fields.FIELD_STATS_TABLE, identity.IDENTITY_OBS_TABLE, SIGNIN_TABLE, AUDIT_TABLE,
          TRACE_TABLE) + SNAP_TABLES
RECORD_TABLES = ((TABLE, "raw"), (SIGNIN_TABLE, "raw"), (AUDIT_TABLE, "raw"), (TRACE_TABLE, "raw"),
                 (snapshot.OBJECT_TABLE, "raw"))
_COMMON = (REJECT_TABLE, fields.FIELD_STATS_TABLE, identity.IDENTITY_OBS_TABLE)
WRITES = {UAL_SOURCE: (TABLE,) + _COMMON, entra.SIGNIN_SOURCE: (SIGNIN_TABLE,) + _COMMON,
          entra.AUDIT_SOURCE: (AUDIT_TABLE,) + _COMMON, TRACE_SOURCE: (TRACE_TABLE,) + _COMMON,
          SNAPSHOT_SOURCE: SNAP_TABLES + (fields.FIELD_STATS_TABLE, identity.IDENTITY_OBS_TABLE)}
OPTIONS = ("shape", "part_of", "high_completeness", "prefer_header", "allow_other_tenant", "request", "query_object",
           "command", "powershell_session", "filter_kind")
# The options each source type reads; every other Microsoft 365 option is refused for it
SOURCE_OPTIONS = {UAL_SOURCE: ("shape", "part_of", "high_completeness", "allow_other_tenant", "request",
                               "query_object", "filter_kind"),
                  entra.SIGNIN_SOURCE: ("shape", "part_of", "prefer_header", "allow_other_tenant", "request"),
                  entra.AUDIT_SOURCE: ("shape", "part_of", "prefer_header", "allow_other_tenant", "request"),
                  TRACE_SOURCE: ("shape", "part_of"),
                  SNAPSHOT_SOURCE: ("shape", "part_of", "allow_other_tenant", "request", "command", "snapshot",
                                    "powershell_session")}
COMPLETENESS = {"yes": "high_completeness", "no": "default", "unknown": "unknown"}
# filter_kind: what the analyst states the file's filter selects (Q39; --user-filter gives "user": a user filter, the
# portal's Users or -UserIds, which returns no shared-mailbox or delegate activity [B11])
FILTER_KINDS = ("user",)
FLAGS = {"filter_kind": "--user-filter"}   # an option whose flag is not its key with '-' for '_'
STORE_SCHEMA = 3



def _ddl(columns) -> str:
    return ",\n".join(f"    {name:<19} {kind}" for name, kind in columns)


_UAL_DDL = _ddl(ual.COLUMNS)
SCHEMA = f"""
CREATE TABLE IF NOT EXISTS m365_ual (
    evidence_id         INTEGER NOT NULL,
    ordinal             BIGINT  NOT NULL,
    record_id           VARCHAR NOT NULL,
    row_sha256          VARCHAR NOT NULL,
{_UAL_DDL}
);
CREATE TABLE IF NOT EXISTS m365_reject (
    evidence_id   INTEGER NOT NULL,
    ordinal       BIGINT  NOT NULL,   -- the reject's number in the file, from 1
    line          BIGINT  NOT NULL,   -- the physical line the row starts on (header = line 1)
    part          BIGINT  NOT NULL,
    error_type    VARCHAR NOT NULL,
    error_message VARCHAR NOT NULL,
    raw           JSON    NOT NULL    -- the row's cells, as a JSON array
);
{fields.FIELD_STATS_SCHEMA}
{identity.IDENTITY_OBS_SCHEMA}
CREATE TABLE IF NOT EXISTS m365_signin (
    evidence_id         INTEGER NOT NULL,
    ordinal             BIGINT  NOT NULL,
    record_id           VARCHAR NOT NULL,
    row_sha256          VARCHAR NOT NULL,
{_ddl(entra.SIGNIN_COLUMNS)}
);
CREATE TABLE IF NOT EXISTS m365_dir_audit (
    evidence_id         INTEGER NOT NULL,
    ordinal             BIGINT  NOT NULL,
    record_id           VARCHAR NOT NULL,
    row_sha256          VARCHAR NOT NULL,
{_ddl(entra.AUDIT_COLUMNS)}
);
CREATE TABLE IF NOT EXISTS m365_trace (
    evidence_id         INTEGER NOT NULL,
    ordinal             BIGINT  NOT NULL,
    record_id           VARCHAR NOT NULL,
    row_sha256          VARCHAR NOT NULL,
{_ddl(trace.COLUMNS)}
);
{snapshot.SCHEMA}
CREATE VIEW IF NOT EXISTS m365_ual_unique AS
SELECT * EXCLUDE (copy_rank) FROM (
    SELECT u.*,
           count(*) OVER k AS copies,
           row_number() OVER (PARTITION BY u.organization_id, COALESCE(u.ual_id, u.record_id), u.ual_id IS NULL
                              ORDER BY u.evidence_id, u.ordinal) AS copy_rank
    FROM m365_ual u
    WINDOW k AS (PARTITION BY u.organization_id, COALESCE(u.ual_id, u.record_id), u.ual_id IS NULL)
) WHERE copy_rank = 1;
"""


# ----- the pack interface (valkyrie_ir.registry) ----------------------------------------------------------------

def _types() -> dict:
    return {s.name: s for s in registry.declared(PACK_ID)}


def names() -> tuple[str, ...]:
    return tuple(_types())


def get(name: str):
    return _types().get(name)


def tables() -> tuple[str, ...]:
    return TABLES


def schema() -> str:
    return SCHEMA


def tables_written(name: str) -> tuple[str, ...]:
    return WRITES.get(name, ()) if name in _types() else ()


def shape_status(shape: str) -> str:
    """The status of a shape in knowledge/m365/shapes.json (``no_parser`` for one it does not list)."""
    from valkyrie_ir.knowledge import dated
    for e in dated.m365("shapes").entries:
        if e.get("shape") == shape:
            return e["status"]
    return "no_parser"


# ----- coverage (valkyrie_ir.coverage.pack_rules) ----------------------------------------------------------------

def coverage_rules(case, con, window=None) -> list:
    """The pack's coverage rules over ``window``, by default the case's incident window
    (valkyrie_ir.m365.coverage_rules)."""
    from valkyrie_ir.m365 import coverage_rules as rules_module
    return rules_module.rules(case, con, window)


# ----- intake ---------------------------------------------------------------------------------------------------

def _chunks(path, comp: str, label):
    from valkyrie_ir import intake as driver
    if comp == "gzip":
        return driver._gzip_chunks(path, label)
    if comp != "none":
        raise driver.IntakeError(f"{label}: a {comp} file cannot be read as --source {UAL_SOURCE}")
    return driver._file_chunks(path)


def _head(path, comp: str, label) -> bytes:
    from valkyrie_ir import intake as driver
    return driver._head_bytes(path, comp, 64, label)


BATCH_ROWS = 100_000   # rows per staging file and per INSERT (design section 13, M5 run 5)


class Stage:
    """Rows staged for one table as JSON Lines files in the case's working folder, at most BATCH_ROWS lines each, so
    that a records list too large for one statement is inserted in batches (``_insert_staged``: one INSERT per file,
    in file order; the batches of one file go into the store before intake commits its entry, and a failure in any
    batch leaves no row of the file, since intake removes the rows of an evidence id it did not commit). Both values
    ``_staging`` returns are this object: it is written to as a file and inserted and removed as a set of paths."""

    def __init__(self, case, work_dir, name: str):
        from pathlib import Path
        Path(work_dir).mkdir(parents=True, exist_ok=True)
        self.case, self.dir, self.name = case, Path(work_dir), name
        self.paths: list = []
        self._f, self._n = None, 0
        self._open()

    def _open(self) -> None:
        k = len(self.paths) + 1
        stem, dot, ext = self.name.rpartition(".")
        name = self.name if k == 1 else f"{stem}.{k:04d}{dot}{ext}"
        path = self.case.guard_output(self.dir / name)
        self.paths.append(path)
        self._f = open(path, "w", encoding="utf-8", newline="\n")
        self._n = 0

    def write(self, line: str) -> None:
        if self._n >= BATCH_ROWS:
            self._f.close()
            self._open()
        self._f.write(line)
        self._n += 1

    def close(self) -> None:
        if self._f is not None:
            self._f.close()

    def remove(self) -> None:
        self.close()
        for path in self.paths:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass


def _staging(con, case, work_dir, name: str):
    st = Stage(case, work_dir, name)
    return st, st


def _unstage(stages) -> None:
    for st in stages:
        st.remove()


def _insert_staged(con, table: str, columns, stage) -> None:
    """INSERT the rows of a Stage, one statement per staging file; each line is one JSON array per row in
    ``columns`` order."""
    casts = []
    for i, (name, kind) in enumerate(columns, 1):
        v = f"a[{i}]"
        casts.append(v if kind == "VARCHAR" else f"CAST({v} AS {kind})")
    for path in stage.paths:
        con.execute(f"INSERT INTO {table} ({', '.join(n for n, _ in columns)}) SELECT {', '.join(casts)} FROM "
                    f"(SELECT json_extract_string(json, '$[*]') AS a FROM read_json_objects(?, "
                    f"format = 'newline_delimited', maximum_object_size = 1073741824))", [str(path)])


def _v(x):
    """A value as the staging file carries it: text, or null."""
    if x is None:
        return None
    if isinstance(x, bool):
        return "true" if x else "false"
    if hasattr(x, "isoformat"):
        return x.isoformat(sep=" ")
    return x if isinstance(x, str) else str(x)


UAL_STAGE = (("evidence_id", "INTEGER"), ("ordinal", "BIGINT"), ("record_id", "VARCHAR"),
             ("row_sha256", "VARCHAR")) + ual.COLUMNS
OBS_STAGE = (("evidence_id", "INTEGER"), ("record_table", "VARCHAR"), ("record_id", "VARCHAR"),
             ("field", "VARCHAR"), ("subject", "VARCHAR"), ("key_type", "VARCHAR"), ("key_raw", "VARCHAR"),
             ("key_norm", "VARCHAR"), ("role", "VARCHAR"))
REJECT_STAGE = (("evidence_id", "INTEGER"), ("ordinal", "BIGINT"), ("line", "BIGINT"), ("part", "BIGINT"),
                ("error_type", "VARCHAR"), ("error_message", "VARCHAR"), ("raw", "JSON"))


def read_file(path, comp: str, encoding, stated_shape, label, sink=None) -> dict:
    """Read a UAL CSV file whole: every row through ``sink(kind, row, derived)`` when given ('record' or 'reject'),
    the counts, the parts for the cap check and the field statistics. Raises IntakeError for a file that is
    refused."""
    from valkyrie_ir import intake as driver
    head = _head(path, comp, label)
    reader = (ual.GraphRecords if ual.looks_like_object(head, encoding) else
              ual.JsonContent if ual.looks_like_json(head, encoding) else ual.CsvFile)
    try:
        f = reader(_chunks(path, comp, label), encoding=encoding, stated_shape=stated_shape)
    except ual.CsvError as e:
        raise driver.IntakeError(f"{label}: {e}. Nothing was changed.") from None
    stats = fields.FieldStats()
    parts: list = []
    out = {"shape": f.shape, "collector_basis": f.collector_basis, "header": f.header, "records": 0, "rejects": 0,
           "unparseable": 0, "first": None, "last": None, "tenant_ids": set(), "tenant_counts": {}, "observations": 0,
           "entries_not_read": 0, "user_keys_not_read": 0, "tenant_ids_not_read": 0, "security": {},
           "security_keys_not_in_schema": 0}
    sual = f.shape == "ual.sual_csv"
    has_result = {"ResultIndex", "ResultCount"} <= set(f.header)
    try:
        for row in f:
            while len(parts) < row.part:
                parts.append(ual_caps.Part(has_result_columns=has_result))
            p = parts[row.part - 1]
            if row.reject is not None:   # a row of the export all the same: it counts against the cap
                out["rejects"] += 1
                p.rows += 1
                if sual:
                    p.result_index.append(None)
                    p.result_count.append(None)
                if sink:
                    sink("reject", row, None)
                continue
            out["records"] += 1
            d = ual.derive(row.cells, f.shape, sink("rid", row, None) if sink else "x")
            p.rows += 1
            if sual:
                p.result_index.append(d.columns["result_index"])
                p.result_count.append(d.columns["result_count"])
                p.more_records += int(d.more_records is True)
                p.metadata_unread += int(d.more_records is None)
            for name, st in d.states.items():
                stats.add(name, st)
            if d.columns["audit_data_state"] != "populated":
                out["unparseable"] += 1
            t = d.columns["ts_utc"]
            if t is not None:
                out["first"] = t if out["first"] is None or t < out["first"] else out["first"]
                out["last"] = t if out["last"] is None or t > out["last"] else out["last"]
            out["tenant_ids_not_read"] += int(d.tenant_unparseable)
            org_col = d.columns["organization_id"]
            for org in (org_col if org_col and ual.GUID.fullmatch(org_col) else None, d.other_tenant):
                if org:
                    out["tenant_ids"].add(org)
                    out["tenant_counts"][org.lower()] = out["tenant_counts"].get(org.lower(), 0) + 1
            out["observations"] += len(d.observations)
            if d.security is not None:
                rt, outside = d.security
                out["security"][str(rt)] = out["security"].get(str(rt), 0) + 1
                out["security_keys_not_in_schema"] += outside
            out["entries_not_read"] += d.entries_not_read
            out["user_keys_not_read"] += int(d.user_key_not_read)
            if sink:
                sink("record", row, d)
    except ual.CsvError as e:
        raise driver.IntakeError(f"{label}: {e}. Nothing was changed.") from None
    while len(parts) < f.header_repeats + 1:   # a repeated header with no row after it is an export all the same
        parts.append(ual_caps.Part(has_result_columns=has_result))
    out.update(parts=parts, stats=stats, decoding=f.decoding, blank_lines=f.blank_lines,
               header_repeats=f.header_repeats)
    if f.shape == ual.QUERY:
        out.update(pages=f.pages, layout=f.layout, query_ids=f.query_ids, versions=f.versions)
    return out


def read_query_object(case, path, opts: dict, label):
    """(sidecar record, facts) of the --query-object file of a records list, or (None, None) without one."""
    from pathlib import Path
    from valkyrie_ir import intake as driver
    if opts.get("query_object") is None:
        return None, None
    rec, data = driver.read_sidecar(case, Path(path), "query object", explicit=opts["query_object"])
    try:
        return rec, ual.read_query_object(data)
    except ual.QueryObjectError as e:
        raise driver.IntakeError(f"{label}: --query-object: {e}. Nothing was changed.") from None


def ingest(con, path, comp: str, entry: dict, opts: dict, label) -> dict:
    """Parse one file and store its rows; returns the entry's new keys."""
    eid, sha = entry["evidence_id"], entry["sha256"]
    case, work = opts["_case"], opts["_work_dir"]
    sidecar, facts = read_query_object(case, path, opts, label)
    opts = dict(opts, _query_facts=facts)
    tag = f"{eid}-{sha[:16]}"
    ual_path, ual_f = _staging(con, case, work, f"m365-ual-{tag}.rows.jsonl")
    files = [ual_path]
    try:
        obs_path, obs_f = _staging(con, case, work, f"m365-ual-{tag}.obs.jsonl")
        files.append(obs_path)
        rej_path, rej_f = _staging(con, case, work, f"m365-ual-{tag}.reject.jsonl")
        files.append(rej_path)
        counter = {"ordinal": 0, "reject": 0}

        def sink(kind, row, d):
            if kind == "rid":
                return ual.record_id(sha, counter["ordinal"] + 1)
            if kind == "reject":
                counter["reject"] += 1
                rej_f.write(json.dumps([eid, counter["reject"], row.line, row.part, row.reject[0], row.reject[1],
                                        ual.canonical_json(row.cells["cells"])], ensure_ascii=False) + "\n")
                return None
            counter["ordinal"] += 1
            n = counter["ordinal"]
            rid = ual.record_id(sha, n)
            raw = ual.canonical_json(row.cells)
            vals = [eid, n, rid, ual.row_sha256(raw), row.line, row.part]
            vals += [_v(d.columns[c]) for c, _ in ual.COLUMNS[2:-1]]
            vals.append(raw)
            ual_f.write(json.dumps([_v(x) for x in vals], ensure_ascii=False) + "\n")
            for o in d.observations:
                obs_f.write(json.dumps([eid, o.record_table, o.record_id, o.field, o.subject, o.key_type,
                                        o.key_raw, o.key_norm, o.role], ensure_ascii=False) + "\n")
            return None
        try:
            got = read_file(path, comp, opts.get("encoding_stated"), opts.get("shape"), label, sink)
        finally:
            for fh in (ual_f, obs_f, rej_f):
                fh.close()
        keys = entry_keys(got, opts)
        tenant_keys = check_tenant(case, got["tenant_counts"], opts, label)
        _insert_staged(con, TABLE, UAL_STAGE, ual_path)
        _insert_staged(con, identity.IDENTITY_OBS_TABLE, OBS_STAGE, obs_path)
        _insert_staged(con, REJECT_TABLE, REJECT_STAGE, rej_path)
        fields.insert_rows(con, got["stats"].rows(eid))
    finally:
        _unstage(files)
    if sidecar is not None:
        keys["sidecars"] = [sidecar]
    return {**keys, **tenant_keys}


def check_tenant(case, tenant_counts: dict, opts: dict, label) -> dict:
    """The tenant keys of an entry (valkyrie_ir.m365.tenant); raises IntakeError when the tenant check refuses the
    file, before any of its rows is stored."""
    from valkyrie_ir import intake as driver
    from valkyrie_ir.sendgrid import privacy
    try:
        keys = tenant.decide(case.data, tenant_counts, opts.get("allow_other_tenant"), privacy.redact)
    except tenant.TenantRefused as e:
        raise driver.IntakeError(f"{label}: {e}. Nothing was changed for this file.") from None
    if opts.get("allow_other_tenant") is not None and "cross_tenant" not in keys:
        keys["allow_other_tenant_unused"] = ("the records name no organization tenant" if not tenant_counts
                                             else "no record names a tenant other than the case's")
    return keys


def recognized_entry(entry: dict, found: tuple[str, str]) -> dict:
    """The manifest entry of a file recognized as another tool's output (valkyrie_ir.m365.recognize): no row."""
    collector, reason = found
    return dict(entry, role="recognized", collector=collector, collector_basis=ual.RECOGNIZED, reason=reason,
                store_schema=STORE_SCHEMA, completeness="not_evaluable", cap_state="not_evaluable",
                cap_basis=["recognized only: the file is not read, so its records are not counted"],
                license=recognize.LICENSES[collector])


def entry_keys(got: dict, opts: dict) -> dict:
    """The manifest keys of a read file (module docstring of valkyrie_ir.m365.ual and design section 5.2)."""
    from valkyrie_ir import intake as driver
    shape = got["shape"]
    hc = opts.get("high_completeness")
    if shape != "ual.sual_csv" and hc is not None:
        raise driver.IntakeError(f"--high-completeness applies to Search-UnifiedAuditLog output (ual.sual_csv); the "
                                 f"file is {shape}. Nothing was changed.")
    if shape != ual.QUERY and (opts.get("query_object") is not None or opts.get("request") is not None):
        raise driver.IntakeError(f"--query-object and --request apply to the records of a Graph auditLogQuery "
                                 f"({ual.QUERY}) under --source {UAL_SOURCE}; the file is {shape}. Nothing was "
                                 f"changed.")
    query = _query_keys(got, opts) if shape == ual.QUERY else {}
    if shape == ual.QUERY:
        cap = ual_caps.decide_query(got["pages"], got["records"] + got["rejects"], request=query.pop("_request"),
                                    part_of=opts.get("part_of"), query=opts.get("_query_facts"),
                                    query_ids=query.pop("_ids"))
    else:
        cap = ual_caps.decide(shape, got["parts"], part_of=opts.get("part_of"))
    qualifiers = list(cap["qualifiers"])
    keys = {"shape": shape, "shape_version": ual.SHAPE_VERSION, "shape_status": shape_status(shape),
            "collector": ual.COLLECTORS[shape], "collector_basis": got["collector_basis"],
            "store_schema": STORE_SCHEMA, "columns": got["header"],
            "columns_mapped": ([] if shape in ("ual.mgmt_api_json", ual.QUERY) else
                               ["AuditData"] + (["ResultIndex", "ResultCount"] if shape == "ual.sual_csv" else [])),
            **got["decoding"].as_entry(),
            "records_parsed": got["records"], "records_rejected": got["rejects"],
            "records_audit_data_not_read": got["unparseable"],
            "observed_first_utc": _iso(got["first"]), "observed_last_utc": _iso(got["last"]),
            "cap": cap["cap"], "cap_state": cap["cap_state"], "cap_basis": cap["cap_basis"],
            "cap_parts": cap["parts"], "header_repeats": got["header_repeats"], "blank_lines": got["blank_lines"],
            "tenant_ids": sorted(got["tenant_ids"]), "identity_observations": got["observations"],
            "identity_entries_not_read": got["entries_not_read"],
            "user_keys_not_read": got["user_keys_not_read"],
            "tenant_ids_not_read": got["tenant_ids_not_read"],
            "filter_scope": {"stated": _redact(opts["filter"])} if opts.get("filter") else "unrecorded",
            "field_states": {f: got["stats"].counts(f) for f in got["stats"].fields()}, **query}
    facts = opts.get("_query_facts")
    if facts is not None:
        scope = {"query_object": {"filters": facts["filters"], "filter_start": facts["filter_start"],
                                  "filter_end": facts["filter_end"], "keyword_filter": facts["keyword_filter"]}}
        if opts.get("filter"):
            scope["stated"] = _redact(opts["filter"])
        keys["filter_scope"] = scope
    if got["security"]:   # only an entry that holds a security record type gets these keys
        keys["security_record_types"] = {k: got["security"][k] for k in sorted(got["security"], key=int)}
        keys["security_keys_not_in_schema"] = got["security_keys_not_in_schema"]
    if opts.get("filter_kind") is not None:   # the analyst's statement (--user-filter), masked as --filter is
        keys["filter_kind"] = _redact(opts["filter_kind"])
        keys["filter_kind_basis"] = "stated_by_analyst"
    if opts.get("part_of") is not None:
        keys["part_of"] = _redact(opts["part_of"])   # the label is the analyst's text: addresses masked
    if shape == "ual.sual_csv":
        keys["completeness_mode"] = COMPLETENESS[hc] if hc is not None else "unknown"
        keys["completeness_mode_basis"] = "--high-completeness" if hc is not None else "not stated"
        if keys["completeness_mode"] == "default":
            qualifiers.append("completeness_mode_default")
    if not opts.get("filter") and facts is None:
        qualifiers.append("filter_unrecorded")
    if got["collector_basis"] != ual.RECOGNIZED or opts.get("request") is not None:
        qualifiers.append("stated_by_analyst")
    keys["qualifiers"] = sorted(set(qualifiers))
    return keys


def _query_keys(got: dict, opts: dict) -> dict:
    """The entry keys of a file of auditLogQuery records: the query it names, its response bodies and API version,
    and the query object's facts. Raises IntakeError when the request line, the records and the query object name
    different queries or versions."""
    from valkyrie_ir import intake as driver
    from valkyrie_ir.m365 import graph
    ids = list(got["query_ids"])
    versions = list(got["versions"])
    request = graph.parse_request(opts["request"]) if opts.get("request") else None
    if request is not None:
        try:
            rid = ual.request_query_id(request)
        except ual.CsvError as e:
            raise driver.IntakeError(f"{e}. Nothing was changed.") from None
        if ids and ids[0].lower() != rid.lower():
            raise driver.IntakeError("--request names another auditLogQuery than the records' @odata.context. "
                                     "Nothing was changed.")
        if versions and request.version not in versions:
            raise driver.IntakeError("--request names another API version than the records' @odata.context. "
                                     "Nothing was changed.")
        ids = ids or [rid]
        versions = versions or [request.version]
    facts = opts.get("_query_facts")
    if facts is not None and ids and facts["id"].lower() != ids[0].lower():
        raise driver.IntakeError("--query-object holds the object of another auditLogQuery than the one the records "
                                 "name (their @odata.context or --request). Nothing was changed.")
    keys = {"_request": request, "_ids": ids, "query_id": ids[0] if ids else None,
            "query_id_basis": ("odata_context" if got["query_ids"] else "request_line" if ids else "not shown"),
            "api_version": versions[0] if versions else "unknown", "layout": got["layout"],
            "response_bodies": len(got["pages"])}
    if facts is not None:
        keys["query_object"] = facts
    return keys


def user_filter_problem(e: dict, filter_given: bool = False) -> str | None:
    """Why ``evidence annotate --user-filter`` cannot record ``filter_kind`` ``user`` on the entry ``e`` (Q63), under the
    rules intake applies to ``--user-filter``: it applies to parsed ``m365-ual`` evidence with a recorded filter (a
    ``--filter``, given now or before, a query object, or a ``$filter`` of the request line); None when it can."""
    if e.get("source_type") != UAL_SOURCE or e.get("role") != "parsed":
        return (f"--user-filter applies to parsed --source {UAL_SOURCE} evidence; evidence {e.get('evidence_id')} is "
                f"{e.get('source_type') or 'of no source type'} ({e.get('role')})")
    fs = e.get("filter_scope")
    if filter_given or e.get("filter") or (isinstance(fs, dict) and (fs.get("stated") or fs.get("query_object")
                                                                       or fs.get("request_filter"))):
        return None
    return ("--user-filter states what the file's filter selects: it applies only with a recorded filter (--filter, "
            "--query-object, or a $filter in --request)")


def _redact(text):
    from valkyrie_ir.sendgrid import privacy
    return privacy.redact(text)


def _iso(t):
    return None if t is None else t.strftime("%Y-%m-%dT%H:%M:%S.%fZ").replace(".000000Z", "Z")


class _Reader:
    """What the intake driver (valkyrie_ir.intake) asks of the Microsoft 365 source types."""

    def check_options(self, opts):
        from valkyrie_ir import intake as driver
        from valkyrie_ir.sendgrid import sources as sg
        src = get(opts.get("source"))
        if src is None:
            raise driver.IntakeError(f"--source {opts.get('source')!r} is not a source type of the Microsoft 365 pack")
        reads = SOURCE_OPTIONS[src.name]
        given = [flag for key, flag, on in sg.GENERAL_OPTIONS if key not in src.uses and on(opts)]
        given += ["--" + k.replace("_", "-") for k in sg.PACK_OPTIONS if opts.get(k) is not None and k not in reads]
        given += [FLAGS.get(k, "--" + k.replace("_", "-")) for k in OPTIONS if opts.get(k) is not None
                  and k not in reads and k not in sg.PACK_OPTIONS]
        if given:
            raise driver.IntakeError(f"{', '.join(given)} {'does' if len(given) == 1 else 'do'} not apply to "
                                     f"--source {src.name}")
        shape = opts.get("shape")
        readable = (ual.SHAPES if src.name == UAL_SOURCE else trace.SHAPES if src.name == TRACE_SOURCE
                    else snapshot.SHAPES if src.name == SNAPSHOT_SOURCE else entra.SHAPES[src.name])
        if shape is not None and shape in trace.NO_PARSER and src.name == TRACE_SOURCE:
            raise driver.IntakeError(f"--shape {shape}: no parser in this version reads that shape "
                                     f"({trace.NO_PARSER[shape]})")
        if shape is not None and shape not in readable:
            raise driver.IntakeError(f"--shape {shape}: no parser in this version reads that shape for --source "
                                     f"{src.name} (it reads {', '.join(readable)})")
        part_of = opts.get("part_of")
        if part_of is not None and (not part_of.strip() or len(part_of) > 200
                                    or any(not c.isprintable() for c in part_of)):
            raise driver.IntakeError("--part-of: a label of 1 to 200 printable characters")
        if opts.get("high_completeness") not in (None, *COMPLETENESS):
            raise driver.IntakeError("--high-completeness is yes, no or unknown")
        if src.name == TRACE_SOURCE:
            try:
                trace.check_tz(opts.get("assume_tz") or "UTC")
            except ValueError as e:
                raise driver.IntakeError(str(e)) from None
        if opts.get("prefer_header") not in (None, *entra.PREFER):
            raise driver.IntakeError("--prefer-header is yes, no or unknown")
        try:
            tenant.check_reason(opts.get("allow_other_tenant"))
        except ValueError as e:
            raise driver.IntakeError(str(e)) from None
        if opts.get("request") is not None:
            from valkyrie_ir.m365 import graph
            try:
                graph.parse_request(opts["request"])
            except graph.GraphError as e:
                raise driver.IntakeError(str(e)) from None
            if opts.get("_files", 1) != 1:
                raise driver.IntakeError("--request names the request of one file: intake such files one at a time")
        if opts.get("command") is not None:
            try:
                snapshot.parse_command(opts["command"])
            except snapshot.SnapshotError as e:
                raise driver.IntakeError(str(e)) from None
            if opts.get("_files", 1) != 1:
                raise driver.IntakeError("--command names the command line of one file: intake such files one at a "
                                         "time")
        if opts.get("powershell_session") is not None:
            if opts["powershell_session"] not in snapshot.SESSIONS:
                raise driver.IntakeError(f"--powershell-session is {' or '.join(snapshot.SESSIONS)}")
            if opts.get("command") is None:
                raise driver.IntakeError("--powershell-session states the session of a saved cmdlet output: it "
                                         "applies only with --command")
        if opts.get("filter_kind") is not None:
            if opts["filter_kind"] not in FILTER_KINDS:
                raise driver.IntakeError(f"filter_kind is {' or '.join(FILTER_KINDS)}")
            if not (opts.get("filter") or opts.get("query_object")
                    or "$filter" in (opts.get("request") or "")):
                raise driver.IntakeError("--user-filter states what the file's filter selects: it applies only with a "
                                         "recorded filter (--filter, --query-object, or a $filter in --request)")
        if opts.get("query_object") is not None and opts.get("_files", 1) != 1:
            raise driver.IntakeError("--query-object names the query object of one file: intake such files one at a "
                                     "time")

    def source(self, name):
        return get(name)

    def reads_sidecars(self, name):
        return False

    def is_sidecar(self, path):
        return False

    def redact(self, text):
        from valkyrie_ir.sendgrid import privacy
        return privacy.redact(text)

    def parse_one(self, con, path, comp, stats, entry, opts, label):
        from valkyrie_ir import intake as driver
        entry = dict(entry)
        found = recognize.recognize(label, recognize.siblings_of(path))
        if found is not None:   # another tool's output: hashed and recorded, never parsed
            return recognized_entry(entry, found)
        generic = recognize.generic_hawk_name(label)
        driver._delete_rows(con, [entry["evidence_id"]])   # leftovers from an interrupted intake with the same id
        o = dict(opts, encoding_stated=opts.get("encoding") if opts.get("encoding_explicit") else None)
        if entry["source_type"] == UAL_SOURCE:
            entry.update(ingest(con, path, comp, entry, o, label))
        elif entry["source_type"] == TRACE_SOURCE:
            from valkyrie_ir.m365.trace import intake as trace_intake
            entry.update(trace_intake.ingest(con, path, comp, entry, o, label))
        elif entry["source_type"] == SNAPSHOT_SOURCE:
            from valkyrie_ir.m365.snapshot import intake as snap_intake
            entry.update(snap_intake.ingest(con, path, comp, entry, o, label))
        else:
            from valkyrie_ir.m365.entra import intake as entra_intake
            entry.update(entra_intake.ingest(con, path, comp, entry, o, label))
        if generic is not None:
            entry["recognition_note"] = generic
        return entry

    def member_kind(self, path, opts, label):   # pragma: no cover - zip_ok is False: the driver refuses a zip
        return "none", f"a zip member cannot be read as --source {UAL_SOURCE}"

    def parse_options(self, opts):
        return {k: opts.get(k) for k in OPTIONS if opts.get(k) is not None
                and k not in ("request", "query_object", "command", "powershell_session")}

    def check_maps(self, entries, opts, label):
        return None


READER = _Reader()


# ----- what intake prints ---------------------------------------------------------------------------------------

def _not_populated(e: dict) -> list[str]:
    out = []
    states = e.get("field_states") or {}
    for f in ual.COVERAGE_FIELDS + ("audit_data",):
        c = states.get(f) or {}
        bad = {s: n for s, n in c.items() if s != "populated"}
        if bad:
            out.append(f"{f}: " + ", ".join(f"{n:,} {s}" for s, n in bad.items()))
    return out


def tenant_lines(e: dict) -> list[str]:
    out = [f"case tenant {safe(e.get('tenant_id') or 'not established')} "
           f"({safe(e.get('tenant_basis') or 'not recorded')})"]
    ct = e.get("cross_tenant")
    if isinstance(ct, dict):
        out.append(f"cross-tenant records kept (--allow-other-tenant): {ct.get('records', 0):,} naming "
                   f"{', '.join(ct.get('tenant_ids') or [])}")
    return out


def tenant_warnings(e: dict) -> tuple[list[str], list[str]]:
    w, notes = [], []
    eid = e["evidence_id"]
    ct = e.get("cross_tenant")
    if isinstance(ct, dict):
        w.append(f"evidence {eid}: {ct.get('records', 0):,} record(s) name another tenant than the case's "
                 f"({', '.join(ct.get('tenant_ids') or [])}); they are kept and labeled cross-tenant, as "
                 f"--allow-other-tenant stated")
    if e.get("allow_other_tenant_unused"):
        notes.append(f"evidence {eid}: --allow-other-tenant was given and not used: "
                     f"{e['allow_other_tenant_unused']}")
    if e.get("tenant_basis") == "this_entry":
        notes.append(f"evidence {eid}: the case's tenant is now {e.get('tenant_id')}, from its records; a later file "
                     f"whose records name another tenant is refused unless --allow-other-tenant is given")
    return w, notes


def safe(text) -> str:
    """``text`` as intake and inspect print it: every character that is not printable (ESC, line breaks, format and
    bidirectional controls) written as its escape (valkyrie_ir.intake.shown_name), so that a value from the evidence
    that reaches a printed line (a tenant ID of an earlier entry, a query object's id or status) cannot start a line or
    act on the terminal."""
    from valkyrie_ir.intake import shown_name
    return shown_name(str(text))


def intake_lines(e: dict) -> list[str]:
    if e.get("source_type") == TRACE_SOURCE:
        from valkyrie_ir.m365.trace import intake as trace_intake
        lines = trace_intake.intake_lines(e) + tenant_lines(e)
    elif e.get("source_type") == SNAPSHOT_SOURCE:
        from valkyrie_ir.m365.snapshot import intake as snap_intake
        lines = snap_intake.intake_lines(e) + tenant_lines(e)
    elif e.get("source_type") != UAL_SOURCE:
        from valkyrie_ir.m365.entra import intake as entra_intake
        lines = entra_intake.intake_lines(e) + tenant_lines(e)
    else:
        lines = _ual_intake_lines(e) + tenant_lines(e)
    return [safe(x) for x in lines]


def intake_warnings(e: dict) -> tuple[list[str], list[str]]:
    if e.get("source_type") == TRACE_SOURCE:
        from valkyrie_ir.m365.trace import intake as trace_intake
        w, n = trace_intake.intake_warnings(e)
    elif e.get("source_type") == SNAPSHOT_SOURCE:
        from valkyrie_ir.m365.snapshot import intake as snap_intake
        w, n = snap_intake.intake_warnings(e)
    elif e.get("source_type") != UAL_SOURCE:
        from valkyrie_ir.m365.entra import intake as entra_intake
        w, n = entra_intake.intake_warnings(e)
    else:
        w, n = _ual_intake_warnings(e)
    tw, tn = tenant_warnings(e)
    if e.get("recognition_note"):
        tn.append(f"evidence {e['evidence_id']}: {e['recognition_note']}")
    if e.get("same_content_as") is not None:
        tn.append(f"evidence {e['evidence_id']}: the same content as evidence {e['same_content_as']}, which was "
                  f"recognized as another tool's output and not parsed; this copy is read under its own name, and "
                  f"evidence {e['same_content_as']} stays as it was")
    return [safe(x) for x in w + tw], [safe(x) for x in n + tn]


def verify_store(con, case, e: dict) -> list[str]:
    if e.get("source_type") == TRACE_SOURCE:
        from valkyrie_ir.m365.trace import intake as trace_intake
        return trace_intake.verify_store(con, case, e)
    if e.get("source_type") == SNAPSHOT_SOURCE:
        from valkyrie_ir.m365.snapshot import intake as snap_intake
        return snap_intake.verify_store(con, case, e)
    if e.get("source_type") != UAL_SOURCE:
        from valkyrie_ir.m365.entra import intake as entra_intake
        return entra_intake.verify_store(con, case, e)
    return _ual_verify_store(con, case, e)


def query_lines(e: dict) -> list[str]:
    """What intake prints of the query of a file of auditLogQuery records."""
    q = e.get("query_object")
    out = [f"auditLogQuery {safe(e.get('query_id') or 'not shown')} ({e.get('query_id_basis')}), API version "
           f"{e.get('api_version')}, {e.get('response_bodies', 0):,} response bod"
           f"{'y' if e.get('response_bodies') == 1 else 'ies'} ({e.get('layout')})"]
    if q is None:
        out.append("query object: not recorded (--query-object)")
    else:
        flag = q.get("is_record_count_limit_exceeded")
        out.append(f"query object: status {safe(q.get('status') or 'not given')}, isRecordCountLimitExceeded "
                   f"{'not given' if flag is None else str(flag).lower()}, recordCountLimit "
                   f"{q.get('record_count_limit') if q.get('record_count_limit') is not None else 'not given'}")
    return out


def _ual_intake_lines(e: dict) -> list[str]:
    lines = [f"shape {e.get('shape')} ({e.get('shape_status')}), collector {e.get('collector')} "
             f"({e.get('collector_basis')})",
             f"{e.get('records_parsed', 0):,} records ({e.get('records_audit_data_not_read', 0):,} whose AuditData "
             f"was not read), {e.get('records_rejected', 0):,} rows rejected",
             f"time span (CreationTime, recorded) {e.get('observed_first_utc') or 'none'} to "
             f"{e.get('observed_last_utc') or 'none'}",
             f"cap state {e.get('cap_state')}: " + "; ".join(e.get("cap_basis") or [])]
    if e.get("shape") == ual.QUERY:
        lines[2:2] = query_lines(e)
    np = _not_populated(e)
    lines.append("fields coverage needs that are not populated in every record: " + ("; ".join(np) or "none"))
    lines.append(f"tenant IDs: {', '.join(e.get('tenant_ids') or []) or 'none read'}")
    if e.get("qualifiers"):
        lines.append(f"qualifiers: {', '.join(e['qualifiers'])}")
    return lines


def _ual_intake_warnings(e: dict) -> tuple[list[str], list[str]]:
    eid = e["evidence_id"]
    w, notes = [], []
    state = e.get("cap_state")
    if state == "capped":
        w.append(f"evidence {eid} is capped: the export holds at most what its path returns, and records beyond the "
                 f"cap are not in it ({'; '.join(e.get('cap_basis') or [])})")
    elif state == "not_evaluable":
        w.append(f"evidence {eid}: whether the export reached a cap of its path cannot be decided "
                 f"({'; '.join(e.get('cap_basis') or [])})")
    if not e.get("records_parsed"):
        w.append(f"evidence {eid} holds no records")
    if e.get("records_audit_data_not_read"):
        w.append(f"evidence {eid}: {e['records_audit_data_not_read']:,} record(s) whose AuditData could not be read "
                 f"(not JSON, empty or a PowerShell type name); they are stored and counted, and their fields are "
                 f"not evaluable")
    if e.get("records_rejected"):
        w.append(f"evidence {eid}: {e['records_rejected']:,} row(s) with more or fewer cells than the header; they "
                 f"are stored in m365_reject with their lines")
    if e.get("header_repeats"):
        notes.append(f"evidence {eid}: the header is repeated {e['header_repeats']:,} time(s): the file joins "
                     f"{e['header_repeats'] + 1:,} exports, each checked against the cap on its own")
    if e.get("shape_status") == "schema-derived":
        notes.append(f"evidence {eid}: the parser of {e.get('shape')} is built from vendor schema pages and has not "
                     f"yet been compared with a real export")
    if e.get("collector_basis") != ual.RECOGNIZED:
        notes.append(f"evidence {eid}: the shape is {ual.STATED} (--shape)")
    if e.get("identity_entries_not_read"):
        notes.append(f"evidence {eid}: {e['identity_entries_not_read']:,} Actor or Target entr(ies) of a type not "
                     f"read as an identity (Claim, Other, SPN) or without a value")
    if e.get("tenant_ids_not_read"):
        w.append(f"evidence {eid}: {e['tenant_ids_not_read']:,} record(s) whose OrganizationId (or organizationId) is "
                 f"not a GUID; it is not read as a tenant ID (field state unparseable), so the tenant check does not "
                 f"see a tenant for those records")
    if e.get("security_keys_not_in_schema"):
        notes.append(f"evidence {eid}: {e['security_keys_not_in_schema']:,} AuditData key(s) of security record types "
                     f"that their table on the schema page does not name (another spelling of a key, such as "
                     f"LatestDeliveryLocation for 'Latest Delivery location', is one); they are kept in raw and not "
                     f"read, and the page's key reads not_in_export")
    if e.get("user_keys_not_read"):
        notes.append(f"evidence {eid}: {e['user_keys_not_read']:,} UserKey value(s) not read as a PUID (a workload "
                     f"other than SharePoint, OneDrive and Exchange, or not 16 hexadecimal digits)")
    if e.get("blank_lines"):
        notes.append(f"evidence {eid}: {e['blank_lines']:,} blank line(s) skipped")
    if not e.get("collected_utc"):
        notes.append(f"evidence {eid}: no --collected-utc recorded; retention at collection cannot be computed for "
                     f"it ('valkyrie-ir evidence annotate --collected-utc')")
    return w, notes


# ----- verify ---------------------------------------------------------------------------------------------------

def _ual_verify_store(con, case, e: dict) -> list[str]:
    """Row counts and ordinals; each row's record_id, row_sha256 and every derived column from ``raw`` again; the
    field statistics and identity observations derived again from the rows; then, when the evidence file still has
    its SHA-256, the file read again and its rows compared with the store."""
    from valkyrie_ir.hashing import sha256_file
    eid, sha, shape = e["evidence_id"], e["sha256"], e.get("shape")
    problems = []
    if shape not in ual.SHAPES:
        return [f"evidence {eid}: shape {shape!r} is not one this version reads"]
    names = [c for c, _ in ual.COLUMNS]
    plain = [c for c in names if c not in ("audit_data", "raw")]
    cur = con.execute(f"SELECT ordinal, record_id, row_sha256, {', '.join(plain)}, CAST(audit_data AS VARCHAR), "
                      f"CAST(raw AS VARCHAR) FROM {TABLE} WHERE evidence_id = ? ORDER BY ordinal", [eid])
    stats = fields.FieldStats()
    obs_n, obs_sum, n, bad = 0, 0, 0, {"record_id": 0, "row_sha256": 0, "columns": 0}
    hashes = []
    while True:
        batch = cur.fetchmany(10000)
        if not batch:
            break
        for r in batch:
            n += 1
            ordinal, rid, rsha, *vals = r
            row = dict(zip(plain + ["audit_data", "raw"], vals))
            if ordinal != n:
                problems.append(f"evidence {eid}: the {TABLE} record numbers do not run from 1 to N")
                return problems
            if rid != ual.record_id(sha, ordinal):
                bad["record_id"] += 1
            if rsha != ual.row_sha256(row["raw"]):
                bad["row_sha256"] += 1
            hashes.append((rsha, row["line"], row["part"]))
            try:
                cells = json.loads(row["raw"])
                d = ual.derive(cells, shape, rid)
            except (ValueError, TypeError, AttributeError):
                bad["columns"] += 1
                continue
            want = dict(d.columns)
            got = {c: row[c] for c in ual.DERIVED}
            if want["audit_data"] is not None and got["audit_data"] is not None:
                want["audit_data"], got["audit_data"] = json.loads(want["audit_data"]), json.loads(got["audit_data"])
            if want != got:
                bad["columns"] += 1
            for f, st in d.states.items():
                stats.add(f, st)
            obs_n += len(d.observations)
            for o in d.observations:
                obs_sum = (obs_sum + _tuple_hash((o.record_table, o.record_id, o.field, o.subject, o.key_type,
                                                  o.key_raw, o.key_norm, o.role))) % _MOD
    if n != e.get("records_parsed"):
        problems.append(f"evidence {eid} has {n:,} {TABLE} rows, manifest says {e.get('records_parsed')}")
    problems += [f"evidence {eid}: {k:,} {TABLE} row(s) fail the check of {name}" for name, k in bad.items() if k]
    problems += version_note(e, ual.SHAPE_VERSION, bad["columns"])
    rej = con.execute(f"SELECT count(*) FROM {REJECT_TABLE} WHERE evidence_id = ?", [eid]).fetchone()[0]
    if rej != e.get("records_rejected"):
        problems.append(f"evidence {eid} has {rej:,} {REJECT_TABLE} rows, manifest says {e.get('records_rejected')}")
    stored = con.execute(f"SELECT field, state, n FROM {fields.FIELD_STATS_TABLE} WHERE evidence_id = ? "
                         f"ORDER BY field, state", [eid]).fetchall()
    want_stats = sorted((f, s, k) for _, f, s, k in stats.rows(eid)) if n else []
    if sorted(stored) != want_stats:
        problems.append(f"evidence {eid}: the {fields.FIELD_STATS_TABLE} rows are not the states of the stored "
                        f"records")
        problems += reading_note(e, ual.SHAPE_VERSION)
    nobs = con.execute(f"SELECT count(*) FROM {identity.IDENTITY_OBS_TABLE} WHERE evidence_id = ?",
                       [eid]).fetchone()[0]
    if nobs != obs_n or nobs != e.get("identity_observations"):
        problems.append(f"evidence {eid}: {nobs:,} {identity.IDENTITY_OBS_TABLE} rows; the stored records give "
                        f"{obs_n:,} and the manifest says {e.get('identity_observations')}")
        problems += reading_note(e, ual.SHAPE_VERSION)
    else:
        stored_sum = 0
        cur = con.execute(f"SELECT record_table, record_id, field, subject, key_type, key_raw, key_norm, role FROM "
                          f"{identity.IDENTITY_OBS_TABLE} WHERE evidence_id = ?", [eid])
        while True:
            batch = cur.fetchmany(10000)
            if not batch:
                break
            for r in batch:
                stored_sum = (stored_sum + _tuple_hash(r)) % _MOD
        if stored_sum != obs_sum:
            problems.append(f"evidence {eid}: the {identity.IDENTITY_OBS_TABLE} rows are not the observations the "
                            f"stored records give")
    rejects = con.execute(f"SELECT ordinal, line, part, error_type, error_message, CAST(raw AS VARCHAR) FROM "
                          f"{REJECT_TABLE} WHERE evidence_id = ? ORDER BY ordinal", [eid]).fetchall()
    width = len(e.get("columns") or [])
    for k, (ordinal, line, part, kind, msg, raw) in enumerate(rejects, 1):
        try:
            cells = json.loads(raw)
            if shape == "ual.mgmt_api_json":
                ok = (ordinal == k and kind == ual.NOT_OBJECT and not isinstance(cells, dict)
                      and msg.startswith("element ") and msg.endswith(" of the array is not a JSON object"))
            elif shape == ual.QUERY:
                ok = (ordinal == k and kind == ual.NOT_OBJECT and not isinstance(cells, dict)
                      and msg.startswith("element ") and msg.endswith(" is not a JSON object"))
            else:
                ok = (ordinal == k and kind == "cell_count" and isinstance(cells, list) and len(cells) != width
                      and msg == f"{len(cells):,} cell(s), the header names {width:,}")
        except ValueError:
            ok = False
        if not ok:
            problems.append(f"evidence {eid}: {REJECT_TABLE} row {k} is not a row the file's header refuses")
            break
    path = case.resolve(e.get("path"))
    try:
        intact = path is not None and path.is_file() and sha256_file(path)[0] == sha
    except OSError:
        intact = False
    if intact:
        from valkyrie_ir import intake as driver
        again, again_rej = [], []

        def sink(kind, row, d):
            if kind == "rid":
                return ual.record_id(sha, len(again) + 1)
            if kind == "record":
                again.append((ual.row_sha256(ual.canonical_json(row.cells)), row.line, row.part))
            if kind == "reject":
                again_rej.append((len(again_rej) + 1, row.line, row.part, row.reject[0], row.reject[1],
                                  ual.canonical_json(row.cells["cells"])))
            return None
        try:
            stated = e.get("shape") if e.get("collector_basis") != ual.RECOGNIZED else None
            got = read_file(path, driver._compression(path), _stated_encoding(e), stated, e["path"], sink)
        except (driver.IntakeError, OSError, EOFError, zlib.error, gzip.BadGzipFile) as x:
            return problems + [f"evidence {eid}: the file no longer reads as intake read it ({x})"]
        stored_rej = [(o, li, pa, k, m, ual.canonical_json(json.loads(r))) for o, li, pa, k, m, r in rejects]
        if again != hashes or again_rej != stored_rej:
            problems.append(f"evidence {eid}: the {TABLE} rows are not the rows the file gives when read again")
    return problems


_MOD = 1 << 256


def version_note(e: dict, current: int, failed: int) -> list[str]:
    """The note verify adds when an entry read under an earlier shape_version fails the check of its derived columns:
    this version derives them again under its own reading of the shape (the changes are listed at SHAPE_VERSION)."""
    v = e.get("shape_version")
    if not failed or v == current:
        return []
    return [f"evidence {e['evidence_id']}: it was read with shape_version {v}, and this version reads "
            f"{e.get('shape')} as shape_version {current}; the rows that fail the check of columns may be rows the "
            f"two readings derive differently, not rows that changed"]


def reading_note(e: dict, current: int) -> list[str]:
    """The note verify adds when the field statistics or identity observations of an entry read under an earlier
    shape_version differ from what this version derives (a UAL entry of shape_version 2 that holds a security record
    type gets the states and observations of valkyrie_ir.m365.ual.security only from shape_version 3)."""
    v = e.get("shape_version")
    if v == current:
        return []
    return [f"evidence {e['evidence_id']}: it was read with shape_version {v}, and this version reads "
            f"{e.get('shape')} as shape_version {current}, which derives more field states and observations for some "
            f"record types; the difference may be the two readings, not a change of the rows"]


def _tuple_hash(t) -> int:
    """A SHA-256 of a row's values as an integer; summed modulo 2**256, it compares two sets of rows in any order."""
    return int.from_bytes(hashlib.sha256(json.dumps(list(t), ensure_ascii=False).encode("utf-8")).digest(), "big")


def _stated_encoding(e: dict):
    """The --encoding intake was given, as the entry records it: none when the encoding came from a byte order mark
    or the default."""
    if e.get("encoding_basis") == "first_character":
        return "utf-16"
    if e.get("encoding_basis") == "stated":
        return e.get("encoding")
    return None
