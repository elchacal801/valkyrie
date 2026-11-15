"""The intake of ``--source m365-snapshot`` (valkyrie_ir.m365.snapshot reads the file): its rows in
``m365_snap_response``, ``m365_snap_object`` and ``m365_snap_reject``, the field statistics and identity observations
of its objects, the manifest keys, what intake prints and ``verify``.

Every file needs ``--collected-utc``: a snapshot is the state at collection, and its label is ``--snapshot`` or, by
default, that time (valkyrie_ir.snapshots.label). The manifest entry records the kind, its completeness in this file
with the reason, the request or command line (addresses masked), the API version of a Graph list and the object
counts; never a value of an object (no user principal name, mailbox name or domain is printed or kept in the
entry). The tenant check (valkyrie_ir.m365.tenant) reads the ``id`` of each ``graph.organization`` object, "The
tenant ID" by the organization page; no other kind names a tenant.
"""

import gzip
import json
import zlib

from valkyrie_ir import fields, identity
from valkyrie_ir.m365 import snapshot as snap

STORE_SCHEMA = 3


def _chunks(path, comp: str, label):
    from valkyrie_ir import intake as driver
    if comp == "gzip":
        return driver._gzip_chunks(path, label)
    if comp != "none":
        raise driver.IntakeError(f"{label}: a {comp} file cannot be read as --source {snap.SOURCE}")
    return driver._file_chunks(path)


def parsed_lines(opts: dict):
    """(request, command) of the options, parsed."""
    from valkyrie_ir.m365 import graph
    req = graph.parse_request(opts["request"]) if opts.get("request") else None
    cmd = snap.parse_command(opts["command"]) if opts.get("command") else None
    return req, cmd


def read_file(path, comp: str, opts: dict, label, sha: str, synthetic: bool = False) -> dict:
    """Read a snapshot file whole: its responses, objects (with their record ids), rejects, field statistics and
    observations. Raises IntakeError for a file that is refused."""
    from valkyrie_ir import intake as driver
    from valkyrie_ir.m365 import graph
    try:
        req, cmd = parsed_lines(opts)
        r = snap.read(_chunks(path, comp, label), encoding=opts.get("encoding_stated"), stated_shape=opts.get("shape"),
                      request=req, command=cmd, part_of=opts.get("part_of"))
    except (snap.SnapshotError, graph.GraphError) as e:
        raise driver.IntakeError(f"{label}: {e}. Nothing was changed.") from None
    source = "csv" if r.shape == snap.PS_CSV else "json"
    stats = fields.FieldStats()
    objects, rejects, obs, tenants = [], [], [], {}
    for line, index, value, bad in r.objects:
        if bad is not None:
            rejects.append((line, index, bad, value))
            continue
        rid = snap.record_id(sha, len(objects) + 1)
        o = snap.derive(r.kind, value, source, rid, synthetic)
        if o.reject is not None:
            rejects.append((line, index, o.reject, value))
            continue
        o.line, o.response_index = line, index
        for f, st in o.states.items():
            stats.add(f, st)
        objects.append(o)
        obs.extend(o.observations)
        if r.kind == snap.ORG and o.states.get("org_id") == "populated":
            tenants[o.key.lower()] = tenants.get(o.key.lower(), 0) + 1
    return {"read": r, "objects": objects, "rejects": rejects, "observations": obs, "stats": stats,
            "tenant_counts": tenants, "request": req, "command": cmd}


RESPONSE_COLS = ("evidence_id", "response_index", "line", "kind", "shape", "request_line", "api_version",
                 "odata_context", "next_link", "objects")
OBJECT_COLS = ("evidence_id", "ordinal", "record_id", "row_sha256", "line", "response_index", "kind", "object_key",
               "time_basis", "attrs", "raw")
REJECT_COLS = ("evidence_id", "ordinal", "line", "response_index", "kind", "reason", "raw")


def object_rows(eid: int, sha: str, got: dict) -> list[tuple]:
    out = []
    for n, o in enumerate(got["objects"], 1):
        raw = snap.canonical_json(o.raw)
        out.append((eid, n, snap.record_id(sha, n), snap.row_sha256(raw), o.line, o.response_index, got["read"].kind,
                    o.key, snap.snapshots.TIME_UNKNOWN, snap.canonical_json(o.attrs), raw))
    return out


def _request_line(opts: dict):
    from valkyrie_ir.sendgrid import privacy
    text = opts.get("request") or opts.get("command")
    return privacy.redact(text) if text else None


def ingest(con, path, comp: str, entry: dict, opts: dict, label) -> dict:
    """Parse one file and store its rows; returns the entry's new keys."""
    from valkyrie_ir import intake as driver
    from valkyrie_ir.m365 import pack
    eid, sha = entry["evidence_id"], entry["sha256"]
    if not opts.get("collected_utc"):
        raise driver.IntakeError(f"{label}: --source {snap.SOURCE} needs --collected-utc: a snapshot is the state at "
                                 f"collection. Nothing was changed.")
    got = read_file(path, comp, opts, label, sha)
    r = got["read"]
    tenant_keys = pack.check_tenant(opts["_case"], got["tenant_counts"], opts, label)
    line = _request_line(opts)
    con.executemany(f"INSERT INTO {snap.RESPONSE_TABLE} ({', '.join(RESPONSE_COLS)}) VALUES "
                    f"({', '.join('?' * len(RESPONSE_COLS))})",
                    [(eid, x["response_index"], x["line"], r.kind, r.shape, line, r.api_version, x["context"],
                      x["next_link"], x["objects"]) for x in r.responses])
    rows = object_rows(eid, sha, got)
    if rows:
        con.executemany(f"INSERT INTO {snap.OBJECT_TABLE} ({', '.join(OBJECT_COLS)}) VALUES "
                        f"({', '.join('?' * len(OBJECT_COLS))})", rows)
    if got["rejects"]:
        con.executemany(f"INSERT INTO {snap.REJECT_TABLE} ({', '.join(REJECT_COLS)}) VALUES "
                        f"({', '.join('?' * len(REJECT_COLS))})",
                        [(eid, k, li, ix, r.kind, why, snap.canonical_json(v))
                         for k, (li, ix, why, v) in enumerate(got["rejects"], 1)])
    if got["observations"]:
        con.executemany(f"INSERT INTO {identity.IDENTITY_OBS_TABLE} (evidence_id, record_table, record_id, field, "
                        f"subject, key_type, key_raw, key_norm, role) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        [(eid, o.record_table, o.record_id, o.field, o.subject, o.key_type, o.key_raw, o.key_norm,
                          o.role) for o in got["observations"]])
    fields.insert_rows(con, got["stats"].rows(eid))
    return {**entry_keys(got, opts), **tenant_keys}


def entry_keys(got: dict, opts: dict) -> dict:
    """The manifest keys of a read snapshot file (design sections 5.2 and 6.8)."""
    from valkyrie_ir import snapshots
    from valkyrie_ir.m365 import pack
    r = got["read"]
    keys = {"shape": r.shape, "shape_version": snap.SHAPE_VERSION, "shape_status": pack.shape_status(r.shape),
            "collector": "graph" if r.shape == snap.GRAPH_SHAPE else "exo-powershell",
            "collector_basis": r.collector_basis, "store_schema": STORE_SCHEMA,
            "snapshot": snapshots.label({"snapshot": opts.get("snapshot"), "collected_utc": opts.get("collected_utc")}),
            "snapshot_basis": "--snapshot" if opts.get("snapshot") else "--collected-utc",
            "snapshot_kind": r.kind, "snapshot_kind_basis": r.kind_basis,
            "completeness": r.completeness, "completeness_reason": r.completeness_reason,
            "layout": r.layout, "responses": len(r.responses), **r.decoding.as_entry(),
            "records_parsed": len(got["objects"]), "records_rejected": len(got["rejects"]),
            "tenant_ids": sorted(got["tenant_counts"]), "identity_observations": len(got["observations"]),
            "field_states": {f: got["stats"].counts(f) for f in got["stats"].fields()}}
    if r.api_version is not None:
        keys["api_version"] = r.api_version
    if r.cap is not None:
        keys["cap_state"], keys["cap_basis"] = r.cap["cap_state"], r.cap["cap_basis"]
    if opts.get("request"):
        keys["request_line"] = _request_line(opts)
    if opts.get("command"):
        keys["command_line"] = _request_line(opts)
    if opts.get("powershell_session"):   # the analyst's statement of the session the cmdlet ran in
        keys["powershell_session"] = opts["powershell_session"]
        keys["powershell_session_basis"] = snap.STATED
    if r.type_line:
        keys["type_line_skipped"] = True
    if opts.get("part_of") is not None:
        keys["part_of"] = pack._redact(opts["part_of"])
    qualifiers = []
    if r.collector_basis != snap.RECOGNIZED or opts.get("request") or opts.get("command"):
        qualifiers.append("stated_by_analyst")
    if r.completeness == snapshots.NOT_EVALUABLE:
        qualifiers.append("cap_not_evaluable")
    keys["qualifiers"] = sorted(qualifiers)
    return keys


# ----- what intake prints -----------------------------------------------------------------------------------------

def intake_lines(e: dict) -> list[str]:
    lines = [f"shape {e.get('shape')} ({e.get('shape_status')}), snapshot kind {e.get('snapshot_kind')} "
             f"({e.get('snapshot_kind_basis')}), collector {e.get('collector')} ({e.get('collector_basis')})",
             f"snapshot {e.get('snapshot')} ({e.get('snapshot_basis')})",
             f"{e.get('records_parsed', 0):,} objects, {e.get('records_rejected', 0):,} rejected, in "
             f"{e.get('responses', 0):,} response(s)" + (f", API version {e['api_version']}" if e.get("api_version")
                                                         else ""),
             f"completeness {e.get('completeness')}: {e.get('completeness_reason')}"]
    bad = []
    for f, c in sorted((e.get("field_states") or {}).items()):
        b = {s: n for s, n in c.items() if s != "populated"}
        if b:
            bad.append(f"{f}: " + ", ".join(f"{n:,} {s}" for s, n in sorted(b.items())))
    lines.append("fields not populated in every object: " + ("; ".join(bad) or "none"))
    if e.get("qualifiers"):
        lines.append(f"qualifiers: {', '.join(e['qualifiers'])}")
    return lines


def intake_warnings(e: dict) -> tuple[list[str], list[str]]:
    eid = e["evidence_id"]
    w, notes = [], []
    if e.get("completeness") != "complete":
        w.append(f"evidence {eid}: the {e.get('snapshot_kind')} snapshot is {e.get('completeness')} "
                 f"({e.get('completeness_reason')}); what it does not hold is not evaluable, never absent")
    if not e.get("records_parsed"):
        w.append(f"evidence {eid} holds no snapshot object")
    if e.get("records_rejected"):
        w.append(f"evidence {eid}: {e['records_rejected']:,} element(s) not read as an object (stored in "
                 f"{snap.REJECT_TABLE} with their lines)")
    states = e.get("field_states") or {}
    damaged = sum(n for c in states.values() for st, n in c.items() if st in ("serialization_damaged", "unparseable"))
    if damaged:
        w.append(f"evidence {eid}: {damaged:,} property value(s) not read as written (a .NET type name where a value "
                 f"was expected, or a value of another form); those properties are not evaluable for those objects")
    if e.get("snapshot_kind") == snap.USERS and (states.get("users_assigned_licenses") or {}).get("not_in_export"):
        w.append(f"evidence {eid}: {states['users_assigned_licenses']['not_in_export']:,} user object(s) without "
                 f"assignedLicenses (the user page: returned only on $select); their licenses are not evaluable")
    if e.get("snapshot_kind") == snap.AALC:
        session = e.get("powershell_session")
        if session == "exchange-online":
            notes.append(f"evidence {eid}: UnifiedAuditLogIngestionEnabled is read as the state at collection, in "
                         f"Exchange Online PowerShell as the analyst states (--powershell-session): False reads as "
                         f"auditing off at collection")
        elif session == "security-compliance":
            notes.append(f"evidence {eid}: the analyst states the output is from Security & Compliance PowerShell, "
                         f"where UnifiedAuditLogIngestionEnabled is always False: the auditing status is not read "
                         f"from it")
        else:
            notes.append(f"evidence {eid}: UnifiedAuditLogIngestionEnabled is read as the state at collection; False "
                         f"is not read as auditing off, since Security & Compliance PowerShell always returns False "
                         f"and no session is stated (--powershell-session exchange-online states it)")
    if e.get("snapshot_kind") == snap.ORGCFG:
        notes.append(f"evidence {eid}: AuditDisabled is read as the state at collection (False: mailbox auditing on "
                     f"by default is on; True: it is off); it does not show since when")
    if e.get("snapshot_kind") == snap.MAILBOX:
        notes.append(f"evidence {eid}: AuditEnabled is read as the state at collection; with mailbox auditing on by "
                     f"default it always shows True, so it does not show that a mailbox was set with Set-Mailbox "
                     f"-AuditEnabled $true")
    if e.get("type_line_skipped"):
        notes.append(f"evidence {eid}: the first line (#TYPE) was skipped as Export-Csv's type line")
    if e.get("shape_status") == "schema-derived":
        notes.append(f"evidence {eid}: the reader of {e.get('shape')} is built from vendor pages and has not yet been "
                     f"compared with a real export")
    return w, notes


# ----- verify -----------------------------------------------------------------------------------------------------

def verify_store(con, case, e: dict) -> list[str]:
    """Row counts; each object's record_id, row_sha256 and attributes from ``raw`` again; the field statistics and
    observations derived again; then, when the evidence file still has its SHA-256, the file read again and its rows
    compared with the store."""
    from valkyrie_ir.hashing import sha256_file
    eid, sha = e["evidence_id"], e["sha256"]
    kind = e.get("snapshot_kind")
    problems = []
    if e.get("shape") not in snap.SHAPES or kind not in snap.KINDS:
        return [f"evidence {eid}: snapshot shape {e.get('shape')!r} or kind {kind!r} is not one this version reads"]
    rows = con.execute(f"SELECT {', '.join(OBJECT_COLS[1:])} FROM {snap.OBJECT_TABLE} WHERE evidence_id = ? "
                       f"ORDER BY ordinal", [eid]).fetchall()
    if len(rows) != e.get("records_parsed"):
        problems.append(f"evidence {eid} has {len(rows):,} {snap.OBJECT_TABLE} rows, manifest says "
                        f"{e.get('records_parsed')}")
    source = "csv" if e.get("shape") == snap.PS_CSV else "json"
    stats = fields.FieldStats()
    bad, obs = 0, []
    for n, (ordinal, rid, rsha, line, index, k, key, basis, attrs, raw) in enumerate(rows, 1):
        try:
            value = json.loads(raw)
            o = snap.derive(kind, value, source, rid)
            ok = (ordinal == n and rid == snap.record_id(sha, n) and rsha == snap.row_sha256(raw) and k == kind
                  and o.reject is None and o.key == key and json.loads(attrs) == o.attrs)
        except (ValueError, TypeError):
            ok, o = False, None
        if not ok:
            bad += 1
            continue
        for f, st in o.states.items():
            stats.add(f, st)
        obs.extend(o.observations)
    if bad:
        problems.append(f"evidence {eid}: {bad:,} {snap.OBJECT_TABLE} row(s) fail the check of their derived values")
    stored = con.execute(f"SELECT field, state, n FROM {fields.FIELD_STATS_TABLE} WHERE evidence_id = ? "
                         f"ORDER BY field, state", [eid]).fetchall()
    if sorted(stored) != sorted((f, s, k) for _, f, s, k in stats.rows(eid)):
        problems.append(f"evidence {eid}: the {fields.FIELD_STATS_TABLE} rows are not the states of the stored objects")
    got_obs = sorted(con.execute(f"SELECT record_table, record_id, field, subject, key_type, key_raw, key_norm, role "
                                 f"FROM {identity.IDENTITY_OBS_TABLE} WHERE evidence_id = ?", [eid]).fetchall())
    want_obs = sorted((o.record_table, o.record_id, o.field, o.subject, o.key_type, o.key_raw, o.key_norm, o.role)
                      for o in obs)
    if got_obs != want_obs or len(got_obs) != e.get("identity_observations"):
        problems.append(f"evidence {eid}: the {identity.IDENTITY_OBS_TABLE} rows are not the observations the stored "
                        f"objects give")
    nrej = con.execute(f"SELECT count(*) FROM {snap.REJECT_TABLE} WHERE evidence_id = ?", [eid]).fetchone()[0]
    if nrej != e.get("records_rejected"):
        problems.append(f"evidence {eid} has {nrej:,} {snap.REJECT_TABLE} rows, manifest says "
                        f"{e.get('records_rejected')}")
    nresp = con.execute(f"SELECT count(*) FROM {snap.RESPONSE_TABLE} WHERE evidence_id = ?", [eid]).fetchone()[0]
    if nresp != e.get("responses"):
        problems.append(f"evidence {eid} has {nresp:,} {snap.RESPONSE_TABLE} rows, manifest says {e.get('responses')}")
    path = case.resolve(e.get("path"))
    try:
        intact = path is not None and path.is_file() and sha256_file(path)[0] == sha
    except OSError:
        intact = False
    if intact:
        from valkyrie_ir import intake as driver
        opts = {"shape": e.get("shape") if e.get("collector_basis") != snap.RECOGNIZED and e.get("shape") else None,
                "part_of": e.get("part_of"), "encoding_stated": _stated_encoding(e)}
        # the request and command lines are kept with addresses masked: what decides the rows (the list or cmdlet
        # they name) is not masked
        for key, opt in (("request_line", "request"), ("command_line", "command"),
                         ("powershell_session", "powershell_session")):
            if e.get(key):
                opts[opt] = e[key]
        if opts["shape"] == snap.GRAPH_SHAPE:
            opts["shape"] = None
        try:
            again = read_file(path, driver._compression(path), opts, e["path"], sha)
        except (driver.IntakeError, OSError, EOFError, zlib.error, gzip.BadGzipFile) as x:
            return problems + [f"evidence {eid}: the file no longer reads as intake read it ({x})"]
        if [r[1:] for r in object_rows(eid, sha, again)] != [tuple(r) for r in rows]:
            problems.append(f"evidence {eid}: the {snap.OBJECT_TABLE} rows are not the rows the file gives when read "
                            f"again")
    return problems


def _stated_encoding(e: dict):
    if e.get("encoding_basis") == "first_character":
        return "utf-16"
    if e.get("encoding_basis") == "stated":
        return e.get("encoding")
    return None
