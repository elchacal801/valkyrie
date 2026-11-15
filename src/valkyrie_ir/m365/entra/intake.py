"""Intake, what intake prints and ``verify`` for ``--source entra-signins`` and ``--source entra-audit``: a file of
Graph list response bodies (valkyrie_ir.m365.graph) read whole, its records derived (valkyrie_ir.m365.entra) and
stored in ``m365_signin`` or ``m365_dir_audit``, with the paging check, the field states, the identity observations
and the tenant check (valkyrie_ir.m365.tenant) before any row is stored.

**Options.** ``--shape`` states the shape where the file does not tell its API version; ``--request 'GET URL'`` records
the request line of a file of one response body (its API version, its list, its filter, and whether it asked for
the first page); ``--prefer-header {yes,no,unknown}`` states whether the request carried ``Prefer:
include-unknown-enum-members`` (default: not stated, recorded as ``unknown``); ``--part-of`` and
``--allow-other-tenant`` as for the UAL.

**Rejects.** An element of a value array that is not a JSON object is no record: it is stored in ``m365_reject``
(``error_type`` ``not_object``) with the line its body starts on and the body's number as ``part``, and counted.
"""

import gzip
import json
import os
import zlib

from valkyrie_ir import fields, identity, textio
from valkyrie_ir.m365 import entra, graph

STORE_SCHEMA = 3
REJECT_TABLE = "m365_reject"
_CONTRACT = (("evidence_id", "INTEGER"), ("ordinal", "BIGINT"), ("record_id", "VARCHAR"), ("row_sha256", "VARCHAR"))
STAGE = {t: _CONTRACT + cols for t, cols in entra.COLUMNS.items()}
NOT_OBJECT = "not_object"


def _reject_message(index: int, page: int) -> str:
    return f"element {index:,} of the value array of response body {page:,} is not a JSON object"


def _text_of(path, comp: str, encoding, label):
    from valkyrie_ir import intake as driver
    from valkyrie_ir.m365 import pack
    d = textio.Decoding()
    try:
        text = "".join(textio.decode_lines(pack._chunks(path, comp, label), encoding, decoding=d))
    except textio.TextError as e:
        raise driver.IntakeError(f"{label}: {e}. Nothing was changed.") from None
    return text, d


def read_file(path, comp: str, source_type: str, opts: dict, label, sink=None) -> dict:
    """Read a file of Graph list response bodies whole: every record through ``sink(kind, ...)`` when given, the
    counts, the paging check's input and the field statistics. Raises IntakeError for a file that is refused."""
    from valkyrie_ir import intake as driver
    text, decoding = _text_of(path, comp, opts.get("encoding_stated"), label)
    try:
        layout, pages = graph.read_pages(text)
    except graph.GraphError as e:
        raise driver.IntakeError(f"{label}: {e}. The Entra portal downloads and Microsoft-Extractor-Suite output "
                                 f"({', '.join(entra.NO_PARSER[source_type])}) have no parser in this version. "
                                 f"Nothing was changed.") from None
    request = graph.parse_request(opts["request"]) if opts.get("request") else None
    stated = opts.get("shape")
    proto = entra.SHAPES_BY_NAME[entra.SHAPES[source_type][0]]
    try:
        ver = graph.resolve_version(pages, resource=proto.list_path,
                                    stated=entra.SHAPES_BY_NAME[stated].version if stated else None,
                                    request=request, beta_keys=proto.beta_only)
    except graph.GraphError as e:
        raise driver.IntakeError(f"{label}: {e}. Nothing was changed.") from None
    shape = entra.shape_for(source_type, ver.version)
    prefer = opts.get("prefer_header") or "unknown"
    stats = fields.FieldStats()
    out = {"shape": shape.name, "layout": layout, "version": ver, "request": request, "pages": pages,
           "records": 0, "rejects": 0, "first": None, "last": None, "observations": 0, "entries_not_read": 0,
           "header_members": 0, "keys_not_in_schema": set(), "home": set(), "resource": set(), "kinds": {},
           "stats": stats, "decoding": decoding, "prefer": prefer}
    tfield = "created_date_time" if shape.table == "m365_signin" else "activity_date_time"
    for p in pages:
        for i, rec in enumerate(p.values, 1):
            if not isinstance(rec, dict):
                out["rejects"] += 1
                if sink:
                    sink("reject", p, i, rec, None)
                continue
            out["records"] += 1
            rid = sink("rid", p, i, rec, None) if sink else "x"
            d = entra.derive(rec, shape, rid, prefer)
            for name, st in d.states.items():
                stats.add(name, st)
            t = d.columns["ts_utc"]
            if t is not None:
                out["first"] = t if out["first"] is None or t < out["first"] else out["first"]
                out["last"] = t if out["last"] is None or t > out["last"] else out["last"]
            out["observations"] += len(d.observations)
            out["entries_not_read"] += d.entries_not_read
            out["header_members"] += int(d.header_members > 0)   # records, not values
            out["keys_not_in_schema"].update(d.keys_not_in_schema)
            if d.home_tenant:
                out["home"].add(d.home_tenant)
            if d.resource_tenant:
                out["resource"].add(d.resource_tenant)
            if shape.table == "m365_signin":
                k = d.columns["signin_kind"]
                out["kinds"][k] = out["kinds"].get(k, 0) + 1
            if sink:
                sink("record", p, i, rec, d)
    out["tfield"] = tfield
    return out


def ingest(con, path, comp: str, entry: dict, opts: dict, label) -> dict:
    """Parse one file and store its rows; returns the entry's new keys."""
    from valkyrie_ir.m365 import pack
    eid, sha = entry["evidence_id"], entry["sha256"]
    case, work = opts["_case"], opts["_work_dir"]
    tag = f"{eid}-{sha[:16]}"
    files = []
    try:
        rows_path, rows_f = pack._staging(con, case, work, f"m365-entra-{tag}.rows.jsonl")
        files.append(rows_path)
        obs_path, obs_f = pack._staging(con, case, work, f"m365-entra-{tag}.obs.jsonl")
        files.append(obs_path)
        rej_path, rej_f = pack._staging(con, case, work, f"m365-entra-{tag}.reject.jsonl")
        files.append(rej_path)
        counter = {"ordinal": 0, "reject": 0}
        table = {"t": None}

        def sink(kind, page, index, rec, d):
            if kind == "rid":
                return entra.record_id(sha, counter["ordinal"] + 1)
            if kind == "reject":
                counter["reject"] += 1
                rej_f.write(json.dumps([eid, counter["reject"], page.line, page.number, NOT_OBJECT,
                                        _reject_message(index, page.number), entra.canonical_json(rec)],
                                       ensure_ascii=False) + "\n")
                return None
            counter["ordinal"] += 1
            n = counter["ordinal"]
            rid = entra.record_id(sha, n)
            raw = entra.canonical_json(rec)
            t = "m365_signin" if "signin_id" in d.columns else "m365_dir_audit"
            table["t"] = t
            vals = [eid, n, rid, entra.row_sha256(raw), page.line, page.number, index]
            vals += [pack._v(d.columns[c]) for c in entra.DERIVED[t]]
            vals.append(raw)
            rows_f.write(json.dumps([pack._v(x) for x in vals], ensure_ascii=False) + "\n")
            for o in d.observations:
                obs_f.write(json.dumps([eid, o.record_table, o.record_id, o.field, o.subject, o.key_type,
                                        o.key_raw, o.key_norm, o.role], ensure_ascii=False) + "\n")
            return None
        try:
            got = read_file(path, comp, entry["source_type"], opts, label, sink)
        finally:
            for fh in (rows_f, obs_f, rej_f):
                fh.close()
        tenant_keys = pack.check_tenant(case, {}, opts, label)
        shape = entra.SHAPES_BY_NAME[got["shape"]]
        pack._insert_staged(con, shape.table, STAGE[shape.table], rows_path)
        pack._insert_staged(con, identity.IDENTITY_OBS_TABLE, pack.OBS_STAGE, obs_path)
        pack._insert_staged(con, REJECT_TABLE, pack.REJECT_STAGE, rej_path)
        fields.insert_rows(con, got["stats"].rows(eid))
    finally:
        for p in files:
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
    return {**entry_keys(got, opts, entry["source_type"]), **tenant_keys}


def _redact(text):
    from valkyrie_ir.sendgrid import privacy
    return privacy.redact(text)


def _filter_of(opts: dict, request) -> tuple:
    if opts.get("filter"):
        return {"stated": _redact(opts["filter"])}, "--filter"
    if request is not None:   # the $filter of the request line, with addresses masked as in request_line
        f = next((v for k, v in request.query.items() if k.lower() == "$filter"), None)
        return ({"request_filter": _redact(f)} if f is not None else {"request_filter": None}), "--request"
    return "unrecorded", None


def entry_keys(got: dict, opts: dict, source_type: str) -> dict:
    """The manifest keys of a read file (design section 5.2)."""
    from valkyrie_ir.m365 import pack
    from valkyrie_ir.sendgrid import privacy
    shape = entra.SHAPES_BY_NAME[got["shape"]]
    ver, req = got["version"], got["request"]
    cap = graph.decide(got["pages"], request=req, part_of=opts.get("part_of"))
    qualifiers = list(cap["qualifiers"])
    stated = ver.basis == "stated"
    scope, scope_basis = _filter_of(opts, req)
    keys = {"shape": shape.name, "shape_version": entra.SHAPE_VERSION, "shape_status": pack.shape_status(shape.name),
            "shape_basis": ver.basis, "collector": shape.collector,
            "collector_basis": entra.STATED if stated else entra.RECOGNIZED,
            "store_schema": STORE_SCHEMA, "api_version": ver.version, "api_version_basis": ver.basis,
            "graph_hosts": sorted({c.host for c in ver.contexts}), "select_projection": any(c.projection
                                                                                           for c in ver.contexts),
            "prefer_unknown_enums": got["prefer"],
            "prefer_unknown_enums_basis": "--prefer-header" if opts.get("prefer_header") else "not stated",
            "layout": got["layout"], "response_bodies": len(got["pages"]),
            **got["decoding"].as_entry(),
            "records_parsed": got["records"], "records_rejected": got["rejects"],
            "observed_first_utc": pack._iso(got["first"]), "observed_last_utc": pack._iso(got["last"]),
            "cap": cap["cap"], "cap_state": cap["cap_state"], "cap_basis": cap["cap_basis"], "cap_parts": cap["parts"],
            "tenant_ids": [], "home_tenant_ids": sorted(got["home"]), "resource_tenant_ids": sorted(got["resource"]),
            "identity_observations": got["observations"], "identity_entries_not_read": got["entries_not_read"],
            "enum_members_needing_header": got["header_members"],
            "keys_not_in_schema": sorted(got["keys_not_in_schema"])[:50],
            "keys_not_in_schema_count": len(got["keys_not_in_schema"]),
            "filter_scope": scope,
            "field_states": {f: got["stats"].counts(f) for f in got["stats"].fields()}}
    if scope_basis:
        keys["filter_scope_basis"] = scope_basis
    if req is not None:
        keys["request_line"] = privacy.redact(opts["request"])
        keys["request_first_page"] = not req.later_page
    if shape.table == "m365_signin":
        keys["signin_kinds"] = dict(sorted(got["kinds"].items()))
        if shape.version == "beta":
            text = (scope.get("stated") or scope.get("request_filter")) if isinstance(scope, dict) else None
            if text:
                keys["default_interactive_only"] = "no" if "signineventtypes" in text.lower() else "yes"
            else:   # no filter: the request line shows none (yes), or nothing is recorded (unknown)
                keys["default_interactive_only"] = "yes" if req is not None else "unknown"
    if opts.get("part_of") is not None:
        keys["part_of"] = _redact(opts["part_of"])   # the label is the analyst's text: addresses masked
    if scope == "unrecorded":
        qualifiers.append("filter_unrecorded")
    if stated or req is not None:   # the request line is the analyst's statement: it decides the filter and the cap
        qualifiers.append("stated_by_analyst")
    keys["qualifiers"] = sorted(set(qualifiers))
    return keys


# ----- what intake prints ---------------------------------------------------------------------------------------

def _not_populated(e: dict) -> list[str]:
    shape = entra.SHAPES_BY_NAME.get(e.get("shape"))
    out = []
    states = e.get("field_states") or {}
    for f in (shape.coverage_fields if shape else ()):
        c = states.get(f) or {}
        bad = {s: n for s, n in c.items() if s != "populated"}
        if bad:
            out.append(f"{f}: " + ", ".join(f"{n:,} {s}" for s, n in bad.items()))
    return out


def _masked(e: dict) -> list[str]:
    out = []
    for f, c in sorted((e.get("field_states") or {}).items()):
        if c.get("enum_mask_possible"):
            out.append(f"{f} {c['enum_mask_possible']:,}")
    return out


def intake_lines(e: dict) -> list[str]:
    lines = [f"shape {e.get('shape')} ({e.get('shape_status')}), API version {e.get('api_version')} "
             f"({e.get('api_version_basis')}), collector {e.get('collector')} ({e.get('collector_basis')})",
             f"{e.get('records_parsed', 0):,} records in {e.get('response_bodies', 0):,} response bod"
             f"{'y' if e.get('response_bodies') == 1 else 'ies'}, {e.get('records_rejected', 0):,} rejected",
             f"time span ({'createdDateTime' if e.get('source_type') == entra.SIGNIN_SOURCE else 'activityDateTime'}"
             f", occurred) {e.get('observed_first_utc') or 'none'} to {e.get('observed_last_utc') or 'none'}",
             f"cap state {e.get('cap_state')}: " + "; ".join(e.get("cap_basis") or []),
             f"Prefer: include-unknown-enum-members: {e.get('prefer_unknown_enums')} "
             f"({e.get('prefer_unknown_enums_basis')})"]
    np = _not_populated(e)
    lines.append("fields coverage needs that are not populated in every record: " + ("; ".join(np) or "none"))
    if e.get("signin_kinds"):
        lines.append("sign-in kinds: " + ", ".join(f"{k} {n:,}" for k, n in e["signin_kinds"].items()))
    if e.get("home_tenant_ids") or e.get("resource_tenant_ids"):
        lines.append(f"home tenant IDs: {', '.join(e.get('home_tenant_ids') or []) or 'none'}; resource tenant "
                     f"IDs: {', '.join(e.get('resource_tenant_ids') or []) or 'none'}")
    if e.get("qualifiers"):
        lines.append(f"qualifiers: {', '.join(e['qualifiers'])}")
    return lines


def intake_warnings(e: dict) -> tuple[list[str], list[str]]:
    from valkyrie_ir.sendgrid.schema import shown_name
    eid = e["evidence_id"]
    w, notes = [], []
    state = e.get("cap_state")
    if state == "capped":
        w.append(f"evidence {eid} is capped: the saved list stops before its end, and the records of the later pages "
                 f"are not in it ({'; '.join(e.get('cap_basis') or [])})")
    elif state == "not_evaluable":
        w.append(f"evidence {eid}: whether the saved list is complete cannot be decided "
                 f"({'; '.join(e.get('cap_basis') or [])})")
    if not e.get("records_parsed"):
        w.append(f"evidence {eid} holds no records")
    if e.get("records_rejected"):
        w.append(f"evidence {eid}: {e['records_rejected']:,} element(s) of a value array that are not JSON objects; "
                 f"they are stored in m365_reject with their response body")
    masked = _masked(e)
    if masked:
        w.append(f"evidence {eid}: the request did not carry Prefer: include-unknown-enum-members, or that is not "
                 f"recorded, so the values of these evolvable enum fields are not read as the members they name "
                 f"(field state enum_mask_possible): {', '.join(masked)}")
    if e.get("enum_members_needing_header"):
        notes.append(f"evidence {eid}: {e['enum_members_needing_header']:,} record(s) hold an enum member that Graph "
                     f"returns only with the Prefer header, so the header was sent for those responses")
        if e.get("prefer_unknown_enums") == "no":
            w.append(f"evidence {eid}: --prefer-header no was stated, but {e['enum_members_needing_header']:,} "
                     f"record(s) hold a member returned only with the header; check how the file was collected")
    if e.get("default_interactive_only") in ("yes", "unknown"):
        why = ("the request line has no filter on signInEventTypes" if e["default_interactive_only"] == "yes"
               else "the filter is not recorded")
        notes.append(f"evidence {eid}: the beta sign-in list returns interactive sign-ins only unless the request "
                     f"filters on signInEventTypes ({why}; graph-beta.signin-default-filter)")
    if e.get("keys_not_in_schema_count"):
        names = ", ".join(shown_name(k) for k in e.get("keys_not_in_schema") or [])
        notes.append(f"evidence {eid}: {e['keys_not_in_schema_count']:,} record key(s) that neither the {e.get('api_version')} "
                     f"resource page nor $metadata lists ({names}); they are kept in raw and not mapped")
    if e.get("shape_status") == "schema-derived":
        notes.append(f"evidence {eid}: the parser of {e.get('shape')} is built from vendor schema pages and has not "
                     f"yet been compared with a real export")
    if e.get("collector_basis") != entra.RECOGNIZED:
        notes.append(f"evidence {eid}: the shape is {entra.STATED} (--shape)")
    if e.get("request_line") is not None:
        notes.append(f"evidence {eid}: the request line is {entra.STATED} (--request); the filter and the paging "
                     f"check rest on it")
    if e.get("identity_entries_not_read"):
        notes.append(f"evidence {eid}: {e['identity_entries_not_read']:,} targetResources entr(ies) of a type not read "
                     f"as an identity, or without an id")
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
    shape = entra.SHAPES_BY_NAME.get(e.get("shape"))
    if shape is None or shape.source_type != e.get("source_type"):
        return [f"evidence {eid}: shape {e.get('shape')!r} is not one this version reads for {e.get('source_type')}"]
    prefer = e.get("prefer_unknown_enums")
    if prefer not in entra.PREFER:
        return [f"evidence {eid}: prefer_unknown_enums {prefer!r} is not yes, no or unknown"]
    table = shape.table
    derived = list(entra.DERIVED[table])
    json_cols = {c for c, k in entra.COLUMNS[table] if k == "JSON"} - {"raw"}
    sel = [f"CAST({c} AS VARCHAR)" if c in json_cols else c for c in derived]
    cur = con.execute(f"SELECT ordinal, record_id, row_sha256, line, page, page_index, {', '.join(sel)}, "
                      f"CAST(raw AS VARCHAR) FROM {table} WHERE evidence_id = ? ORDER BY ordinal", [eid])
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
            ordinal, rid, rsha, line, page, index, *vals = r
            raw = vals[-1]
            got = dict(zip(derived, vals[:-1]))
            if ordinal != n:
                return [f"evidence {eid}: the {table} record numbers do not run from 1 to N"]
            if rid != entra.record_id(sha, ordinal):
                bad["record_id"] += 1
            if rsha != entra.row_sha256(raw):
                bad["row_sha256"] += 1
            places.append((rsha, line, page, index))
            try:
                d = entra.derive(json.loads(raw), shape, rid, prefer)
            except (ValueError, TypeError):
                bad["columns"] += 1
                continue
            want = dict(d.columns)
            for c in json_cols:
                if want[c] is not None and got[c] is not None:
                    want[c], got[c] = json.loads(want[c]), json.loads(got[c])
            if want != got:
                bad["columns"] += 1
            for f, st in d.states.items():
                stats.add(f, st)
            obs_n += len(d.observations)
            for o in d.observations:
                obs_sum = (obs_sum + pack._tuple_hash((o.record_table, o.record_id, o.field, o.subject, o.key_type,
                                                       o.key_raw, o.key_norm, o.role))) % pack._MOD
    if n != e.get("records_parsed"):
        problems.append(f"evidence {eid} has {n:,} {table} rows, manifest says {e.get('records_parsed')}")
    problems += [f"evidence {eid}: {k:,} {table} row(s) fail the check of {name}" for name, k in bad.items() if k]
    problems += pack.version_note(e, entra.SHAPE_VERSION, bad.get("columns", 0))
    rejects = con.execute(f"SELECT ordinal, line, part, error_type, error_message, CAST(raw AS VARCHAR) FROM "
                          f"{REJECT_TABLE} WHERE evidence_id = ? ORDER BY ordinal", [eid]).fetchall()
    if len(rejects) != e.get("records_rejected"):
        problems.append(f"evidence {eid} has {len(rejects):,} {REJECT_TABLE} rows, manifest says "
                        f"{e.get('records_rejected')}")
    for k, (ordinal, line, part, kind, msg, raw) in enumerate(rejects, 1):
        try:
            value = json.loads(raw)
            ok = ordinal == k and kind == NOT_OBJECT and not isinstance(value, dict) and msg.endswith(
                f"of the value array of response body {part:,} is not a JSON object")
        except (ValueError, TypeError):
            ok = False
        if not ok:
            problems.append(f"evidence {eid}: {REJECT_TABLE} row {k} is not an element a value array refuses")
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
        for r in con.execute(f"SELECT record_table, record_id, field, subject, key_type, key_raw, key_norm, role "
                             f"FROM {identity.IDENTITY_OBS_TABLE} WHERE evidence_id = ?", [eid]).fetchall():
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

        def sink(kind, page, index, rec, d):
            if kind == "rid":
                return entra.record_id(sha, len(again) + 1)
            if kind == "record":
                again.append((entra.row_sha256(entra.canonical_json(rec)), page.line, page.number, index))
            if kind == "reject":
                again_rej.append((len(again_rej) + 1, page.line, page.number, NOT_OBJECT,
                                  _reject_message(index, page.number), entra.canonical_json(rec)))
            return None
        opts = {"encoding_stated": pack._stated_encoding(e), "prefer_header": prefer, "shape": e.get("shape")}
        try:
            got = read_file(path, driver._compression(path), e["source_type"], opts, e["path"], sink)
        except (driver.IntakeError, OSError, EOFError, zlib.error, gzip.BadGzipFile) as x:
            return problems + [f"evidence {eid}: the file no longer reads as intake read it ({x})"]
        stored_rej = [(o, li, pa, k, m, entra.canonical_json(json.loads(r))) for o, li, pa, k, m, r in rejects]
        if again != places or again_rej != stored_rej or got["shape"] != e.get("shape"):
            problems.append(f"evidence {eid}: the {table} rows are not the rows the file gives when read again")
    return problems
