"""Intake, what intake prints and ``verify`` for ``--source exo-message-trace``: a message trace CSV file
(valkyrie_ir.m365.trace) read whole, its rows derived and stored in ``m365_trace``, with the cap check
(valkyrie_ir.m365.trace.caps), the field states, the identity observations and the tenant check before any row is
stored.

**Options.** ``--shape`` states the shape (only ``trace.eac_enhanced_csv`` has a parser; the others are refused with
their reason); ``--assume-tz ZONE`` names the time zone of ``origin_timestamp`` values without an offset (default
UTC; the EAC report's zone is the one chosen when it was requested, which the file does not record). Values without an
offset get ``ts_basis`` ``assumed`` either way (the time model's basis for a zone that is not in the value); the entry
records ``time_zone.basis`` ``--assume-tz`` and the qualifier ``stated_by_analyst`` when the option was given (``UTC``
included), and the default's basis and the qualifier ``time_zone_assumed`` when it was not. ``--part-of`` as for the
UAL.

**Rejects.** A row with more or fewer cells than the header is stored in ``m365_reject`` (``error_type``
``cell_count``) with its line and part, and counted.

**What is printed and recorded** names counts: sender and recipient addresses are personal data, stored in the case's
store (``m365_trace``, ``m365_identity_obs``) and never printed by intake or written to the manifest.
"""

import gzip
import json
import os
import zlib

from valkyrie_ir import fields, identity
from valkyrie_ir.m365 import trace
from valkyrie_ir.m365.trace import caps as trace_caps

STORE_SCHEMA = 3
REJECT_TABLE = "m365_reject"
STAGE = (("evidence_id", "INTEGER"), ("ordinal", "BIGINT"), ("record_id", "VARCHAR"),
         ("row_sha256", "VARCHAR")) + trace.COLUMNS
CELL_COUNT = "cell_count"


def _tz(opts: dict) -> str:
    return trace.check_tz(opts.get("assume_tz") or "UTC")


def read_file(path, comp: str, opts: dict, label, sink=None) -> dict:
    """Read a message trace CSV file whole: every row through ``sink(kind, row, derived)`` when given ('rid',
    'record' or 'reject'), the counts, the parts for the cap check and the field statistics. Raises IntakeError for a
    file that is refused."""
    from valkyrie_ir import intake as driver
    from valkyrie_ir.m365 import pack
    try:
        tz = _tz(opts)
    except ValueError as e:
        raise driver.IntakeError(str(e)) from None
    try:
        f = trace.CsvFile(pack._chunks(path, comp, label), encoding=opts.get("encoding_stated"),
                          stated_shape=opts.get("shape"))
    except trace.TraceError as e:
        raise driver.IntakeError(f"{label}: {e}. Nothing was changed.") from None
    stats = fields.FieldStats()
    parts: list[int] = []
    out = {"shape": f.shape, "collector_basis": f.collector_basis, "header": f.header, "columns": f.columns,
           "records": 0, "rejects": 0, "first": None, "last": None, "observations": 0, "not_split": 0,
           "time_assumed": 0, "tz": tz, "stats": stats}
    try:
        for row in f:
            while len(parts) < row.part:
                parts.append(0)
            parts[row.part - 1] += 1
            if row.reject is not None:
                out["rejects"] += 1
                if sink:
                    sink("reject", row, None)
                continue
            out["records"] += 1
            d = trace.derive(row.cells, f.columns, sink("rid", row, None) if sink else "x", tz)
            for name, st in d.states.items():
                stats.add(name, st)
            t = d.columns["ts_utc"]
            if t is not None:
                out["first"] = t if out["first"] is None or t < out["first"] else out["first"]
                out["last"] = t if out["last"] is None or t > out["last"] else out["last"]
            out["observations"] += len(d.observations)
            out["not_split"] += int(d.recipients_not_split)
            out["time_assumed"] += int(d.time_assumed)
            if sink:
                sink("record", row, d)
    except trace.TraceError as e:
        raise driver.IntakeError(f"{label}: {e}. Nothing was changed.") from None
    while len(parts) < f.header_repeats + 1:   # a repeated header with no row after it is a report all the same
        parts.append(0)
    out.update(parts=parts, decoding=f.decoding, blank_lines=f.blank_lines, header_repeats=f.header_repeats,
               signature=f.signature)
    return out


def ingest(con, path, comp: str, entry: dict, opts: dict, label) -> dict:
    """Parse one file and store its rows; returns the entry's new keys."""
    from valkyrie_ir.m365 import pack
    eid, sha = entry["evidence_id"], entry["sha256"]
    case, work = opts["_case"], opts["_work_dir"]
    tag = f"{eid}-{sha[:16]}"
    files = []
    try:
        rows_path, rows_f = pack._staging(con, case, work, f"m365-trace-{tag}.rows.jsonl")
        files.append(rows_path)
        obs_path, obs_f = pack._staging(con, case, work, f"m365-trace-{tag}.obs.jsonl")
        files.append(obs_path)
        rej_path, rej_f = pack._staging(con, case, work, f"m365-trace-{tag}.reject.jsonl")
        files.append(rej_path)
        counter = {"ordinal": 0, "reject": 0}

        def sink(kind, row, d):
            if kind == "rid":
                return trace.record_id(sha, counter["ordinal"] + 1)
            if kind == "reject":
                counter["reject"] += 1
                rej_f.write(json.dumps([eid, counter["reject"], row.line, row.part, row.reject[0], row.reject[1],
                                        trace.canonical_json(row.cells["cells"])], ensure_ascii=False) + "\n")
                return None
            counter["ordinal"] += 1
            n = counter["ordinal"]
            rid = trace.record_id(sha, n)
            raw = trace.canonical_json(row.cells)
            vals = [eid, n, rid, trace.row_sha256(raw), row.line, row.part]
            vals += [pack._v(d.columns[c]) for c in trace.DERIVED]
            vals.append(raw)
            rows_f.write(json.dumps([pack._v(x) for x in vals], ensure_ascii=False) + "\n")
            for o in d.observations:
                obs_f.write(json.dumps([eid, o.record_table, o.record_id, o.field, o.subject, o.key_type,
                                        o.key_raw, o.key_norm, o.role], ensure_ascii=False) + "\n")
            return None
        try:
            got = read_file(path, comp, opts, label, sink)
        finally:
            for fh in (rows_f, obs_f, rej_f):
                fh.close()
        keys = entry_keys(got, opts)
        tenant_keys = pack.check_tenant(case, {}, opts, label)
        pack._insert_staged(con, trace.TABLE, STAGE, rows_path)
        pack._insert_staged(con, identity.IDENTITY_OBS_TABLE, pack.OBS_STAGE, obs_path)
        pack._insert_staged(con, REJECT_TABLE, pack.REJECT_STAGE, rej_path)
        fields.insert_rows(con, got["stats"].rows(eid))
    finally:
        for p in files:
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
    return {**keys, **tenant_keys}


def entry_keys(got: dict, opts: dict) -> dict:
    """The manifest keys of a read file (design section 5.2)."""
    from valkyrie_ir.m365 import pack
    shape = got["shape"]
    cap = trace_caps.decide(got["parts"], got["decoding"].bytes_read, part_of=opts.get("part_of"),
                            signature=got["signature"])
    qualifiers = list(cap["qualifiers"])
    cols = got["columns"]
    # the zone is stated when --assume-tz was given (UTC included); without it, UTC is the default and assumed
    stated_tz = bool(opts.get("assume_tz_explicit")) or (opts.get("assume_tz") or "UTC").upper() != "UTC"
    keys = {"shape": shape, "shape_version": trace.SHAPE_VERSION, "shape_status": pack.shape_status(shape),
            "collector": trace.COLLECTORS[shape], "collector_basis": got["collector_basis"],
            "store_schema": STORE_SCHEMA, "columns": got["header"],
            "columns_mapped": [cols[c] for c in trace.ENHANCED_COLUMNS if cols[c] is not None],
            "columns_missing": [c for c in trace.ENHANCED_COLUMNS if cols[c] is None],
            **got["decoding"].as_entry(),
            "records_parsed": got["records"], "records_rejected": got["rejects"],
            "observed_first_utc": pack._iso(got["first"]), "observed_last_utc": pack._iso(got["last"]),
            "cap": cap["cap"], "cap_state": cap["cap_state"], "cap_basis": cap["cap_basis"], "cap_parts": cap["parts"],
            "header_repeats": got["header_repeats"], "blank_lines": got["blank_lines"],
            "tenant_ids": [], "identity_observations": got["observations"],
            "recipients_not_split": got["not_split"],
            "time_zone": {"assumed": got["tz"], "basis": "--assume-tz" if stated_tz else
                          "default: UTC (the report's time zone is the one chosen in the EAC, which the file does "
                          "not record)", "records": got["time_assumed"]},
            "filter_scope": {"stated": pack._redact(opts["filter"])} if opts.get("filter") else "unrecorded",
            "field_states": {f: got["stats"].counts(f) for f in got["stats"].fields()}}
    if opts.get("part_of") is not None:
        keys["part_of"] = pack._redact(opts["part_of"])
    if got["time_assumed"]:   # values without an offset: placed from the stated zone, or from the default
        qualifiers.append("stated_by_analyst" if stated_tz else "time_zone_assumed")
    if not opts.get("filter"):
        qualifiers.append("filter_unrecorded")
    if got["collector_basis"] != trace.RECOGNIZED:
        qualifiers.append("stated_by_analyst")
    keys["qualifiers"] = sorted(set(qualifiers))
    return keys


# ----- what intake prints ---------------------------------------------------------------------------------------

def _not_populated(e: dict) -> list[str]:
    out = []
    states = e.get("field_states") or {}
    for f in trace.COVERAGE_FIELDS:
        c = states.get(f) or {}
        bad = {s: n for s, n in c.items() if s != "populated"}
        if bad:
            out.append(f"{f}: " + ", ".join(f"{n:,} {s}" for s, n in bad.items()))
    return out


def intake_lines(e: dict) -> list[str]:
    tz = e.get("time_zone") or {}
    lines = [f"shape {e.get('shape')} ({e.get('shape_status')}), collector {e.get('collector')} "
             f"({e.get('collector_basis')})",
             f"{e.get('records_parsed', 0):,} rows, {e.get('records_rejected', 0):,} rejected",
             f"time span (origin_timestamp, occurred) {e.get('observed_first_utc') or 'none'} to "
             f"{e.get('observed_last_utc') or 'none'}; {tz.get('records', 0):,} value(s) without an offset placed "
             f"in UTC from {tz.get('assumed')} ({'--assume-tz' if tz.get('basis') == '--assume-tz' else 'assumed'})",
             f"cap state {e.get('cap_state')}: " + "; ".join(e.get("cap_basis") or [])]
    np = _not_populated(e)
    lines.append("fields coverage needs that are not populated in every record: " + ("; ".join(np) or "none"))
    if e.get("columns_missing"):
        lines.append(f"documented columns not in the file: {', '.join(e['columns_missing'])}")
    lines.append(f"identity observations (sender and recipient addresses, stored, not shown): "
                 f"{e.get('identity_observations', 0):,}")
    if e.get("qualifiers"):
        lines.append(f"qualifiers: {', '.join(e['qualifiers'])}")
    return lines


def intake_warnings(e: dict) -> tuple[list[str], list[str]]:
    eid = e["evidence_id"]
    w, notes = [], []
    state = e.get("cap_state")
    if state == "capped":
        w.append(f"evidence {eid} is capped: the report holds at most what its path returns, and rows beyond the cap "
                 f"are not in it ({'; '.join(e.get('cap_basis') or [])})")
    elif state == "not_evaluable":
        w.append(f"evidence {eid}: whether the report reached a cap of its path cannot be decided "
                 f"({'; '.join(e.get('cap_basis') or [])})")
    if not e.get("records_parsed"):
        w.append(f"evidence {eid} holds no records")
    if e.get("records_rejected"):
        w.append(f"evidence {eid}: {e['records_rejected']:,} row(s) with more or fewer cells than the header; they "
                 f"are stored in m365_reject with their lines")
    tz = e.get("time_zone") or {}
    if tz.get("records") and tz.get("basis") != "--assume-tz":
        w.append(f"evidence {eid}: {tz['records']:,} origin_timestamp value(s) carry no offset and are placed in UTC "
                 f"as if they were UTC; the report's times are in the time zone chosen in the EAC, which the file "
                 f"does not record (eac.result-time-zone). If it was another zone, start a new case and intake the "
                 f"file with --assume-tz ZONE")
    if e.get("recipients_not_split"):
        w.append(f"evidence {eid}: {e['recipients_not_split']:,} Recipient_status value(s) hold more or fewer "
                 f"than one '##': the page gives no separator between recipients, so no recipient address is read "
                 f"from them; they are kept as written")
    if e.get("columns_missing"):
        w.append(f"evidence {eid}: {len(e['columns_missing']):,} column(s) the EAC page lists for the report are not "
                 f"in the file ({', '.join(e['columns_missing'])}); their fields are not_in_export")
    if e.get("header_repeats"):
        notes.append(f"evidence {eid}: the header is repeated {e['header_repeats']:,} time(s): the file joins "
                     f"{e['header_repeats'] + 1:,} reports, each checked against the cap on its own")
    if e.get("shape") == trace.ENHANCED:
        notes.append(f"evidence {eid}: the Enhanced summary report is prepared from archived data, which typically "
                     f"lacks the last 24 hours (eac.archive-lag); the client IP address exists for 10 days only "
                     f"(trace.client-ip)")
    if e.get("shape_status") == "schema-derived":
        notes.append(f"evidence {eid}: the parser of {e.get('shape')} is built from vendor documentation and has not "
                     f"yet been compared with a real export")
    if e.get("collector_basis") != trace.RECOGNIZED:
        notes.append(f"evidence {eid}: the shape is {trace.STATED} (--shape)")
    if e.get("blank_lines"):
        notes.append(f"evidence {eid}: {e['blank_lines']:,} blank line(s) skipped")
    if not e.get("collected_utc"):
        notes.append(f"evidence {eid}: no --collected-utc recorded; retention at collection cannot be computed for "
                     f"it ('valkyrie-ir evidence annotate --collected-utc')")
    return w, notes


# ----- verify ---------------------------------------------------------------------------------------------------

def verify_store(con, case, e: dict) -> list[str]:
    """Row counts and ordinals; each row's record_id, row_sha256 and every derived column from ``raw`` again; the
    field statistics and identity observations derived again; the rejects; then, when the evidence file still has
    its SHA-256, the file read again and its rows compared with the store."""
    from valkyrie_ir.hashing import sha256_file
    from valkyrie_ir.m365 import pack
    eid, sha = e["evidence_id"], e["sha256"]
    if e.get("shape") not in trace.SHAPES:
        return [f"evidence {eid}: shape {e.get('shape')!r} is not one this version reads for {trace.SOURCE}"]
    tz = (e.get("time_zone") or {}).get("assumed") or "UTC"
    try:
        trace.check_tz(tz)
    except ValueError:
        return [f"evidence {eid}: the recorded time zone {tz!r} is not one this system knows"]
    header = e.get("columns") or []
    by_low = {h.lower(): h for h in header}
    columns = {c: by_low.get(c.lower()) for c in trace.ENHANCED_COLUMNS}
    derived = list(trace.DERIVED)
    cur = con.execute(f"SELECT ordinal, record_id, row_sha256, line, part, {', '.join(derived)}, CAST(raw AS VARCHAR) "
                      f"FROM {trace.TABLE} WHERE evidence_id = ? ORDER BY ordinal", [eid])
    problems = []
    stats = fields.FieldStats()
    obs_n, obs_sum, n = 0, 0, 0
    bad = {"record_id": 0, "row_sha256": 0, "columns": 0}
    places = []
    while True:
        batch = cur.fetchmany(10000)
        if not batch:
            break
        for r in batch:
            n += 1
            ordinal, rid, rsha, line, part, *vals = r
            raw = vals[-1]
            got = dict(zip(derived, vals[:-1]))
            if ordinal != n:
                return [f"evidence {eid}: the {trace.TABLE} record numbers do not run from 1 to N"]
            if rid != trace.record_id(sha, ordinal):
                bad["record_id"] += 1
            if rsha != trace.row_sha256(raw):
                bad["row_sha256"] += 1
            places.append((rsha, line, part))
            try:
                d = trace.derive(json.loads(raw), columns, rid, tz)
            except (ValueError, TypeError, AttributeError):
                bad["columns"] += 1
                continue
            if dict(d.columns) != got:
                bad["columns"] += 1
            for f, st in d.states.items():
                stats.add(f, st)
            obs_n += len(d.observations)
            for o in d.observations:
                obs_sum = (obs_sum + pack._tuple_hash((o.record_table, o.record_id, o.field, o.subject, o.key_type,
                                                       o.key_raw, o.key_norm, o.role))) % pack._MOD
    if n != e.get("records_parsed"):
        problems.append(f"evidence {eid} has {n:,} {trace.TABLE} rows, manifest says {e.get('records_parsed')}")
    problems += [f"evidence {eid}: {k:,} {trace.TABLE} row(s) fail the check of {name}" for name, k in bad.items() if k]
    problems += pack.version_note(e, trace.SHAPE_VERSION, bad["columns"])
    rejects = con.execute(f"SELECT ordinal, line, part, error_type, error_message, CAST(raw AS VARCHAR) FROM "
                          f"{REJECT_TABLE} WHERE evidence_id = ? ORDER BY ordinal", [eid]).fetchall()
    if len(rejects) != e.get("records_rejected"):
        problems.append(f"evidence {eid} has {len(rejects):,} {REJECT_TABLE} rows, manifest says "
                        f"{e.get('records_rejected')}")
    width = len(header)
    for k, (ordinal, line, part, kind, msg, raw) in enumerate(rejects, 1):
        try:
            cells = json.loads(raw)
            ok = (ordinal == k and kind == CELL_COUNT and isinstance(cells, list) and len(cells) != width
                  and msg == f"{len(cells):,} cell(s), the header names {width:,}")
        except (ValueError, TypeError):
            ok = False
        if not ok:
            problems.append(f"evidence {eid}: {REJECT_TABLE} row {k} is not a row the file's header refuses")
            break
    stored = con.execute(f"SELECT field, state, n FROM {fields.FIELD_STATS_TABLE} WHERE evidence_id = ? "
                         f"ORDER BY field, state", [eid]).fetchall()
    want_stats = sorted((f, s, k) for _, f, s, k in stats.rows(eid)) if n else []
    if sorted(stored) != want_stats:
        problems.append(f"evidence {eid}: the {fields.FIELD_STATS_TABLE} rows are not the states of the stored "
                        f"records")
    nobs = con.execute(f"SELECT count(*) FROM {identity.IDENTITY_OBS_TABLE} WHERE evidence_id = ?",
                       [eid]).fetchone()[0]
    if nobs != obs_n or nobs != e.get("identity_observations"):
        problems.append(f"evidence {eid}: {nobs:,} {identity.IDENTITY_OBS_TABLE} rows; the stored records give "
                        f"{obs_n:,} and the manifest says {e.get('identity_observations')}")
    else:
        stored_sum = 0
        cur = con.execute(f"SELECT record_table, record_id, field, subject, key_type, key_raw, key_norm, role FROM "
                          f"{identity.IDENTITY_OBS_TABLE} WHERE evidence_id = ?", [eid])
        while True:
            batch = cur.fetchmany(10000)
            if not batch:
                break
            for r in batch:
                stored_sum = (stored_sum + pack._tuple_hash(r)) % pack._MOD
        if stored_sum != obs_sum:
            problems.append(f"evidence {eid}: the {identity.IDENTITY_OBS_TABLE} rows are not the observations the "
                            f"stored records give")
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
                return trace.record_id(sha, len(again) + 1)
            if kind == "record":
                again.append((trace.row_sha256(trace.canonical_json(row.cells)), row.line, row.part))
            if kind == "reject":
                again_rej.append((len(again_rej) + 1, row.line, row.part, row.reject[0], row.reject[1],
                                  trace.canonical_json(row.cells["cells"])))
            return None
        stated = e.get("shape") if e.get("collector_basis") != trace.RECOGNIZED else None
        opts = {"encoding_stated": pack._stated_encoding(e), "shape": stated, "assume_tz": tz}
        try:
            read_file(path, driver._compression(path), opts, e["path"], sink)
        except (driver.IntakeError, OSError, EOFError, zlib.error, gzip.BadGzipFile) as x:
            return problems + [f"evidence {eid}: the file no longer reads as intake read it ({x})"]
        stored_rej = [(o, li, pa, k, m, trace.canonical_json(json.loads(r))) for o, li, pa, k, m, r in rejects]
        if again != places or again_rej != stored_rej:
            problems.append(f"evidence {eid}: the {trace.TABLE} rows are not the rows the file gives when read again")
    return problems
