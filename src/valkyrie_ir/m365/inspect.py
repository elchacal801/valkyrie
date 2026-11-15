"""``valkyrie-ir m365 inspect FILE``: how intake would read a Microsoft 365 file, without a case and without writing
anything (design section 7).

It tells the family (the ``--source`` it would be read as) and the shape, as intake tells them, then reads the whole
file with the parser intake uses and prints the collector and its basis, the columns or keys mapped to fields, the
field states counted over every record, the records and rejects, the observed span, the cap check and how many
tenant IDs the records name. It prints no value of a record: column and key names are escaped (they are text from
the evidence), and tenant IDs, identities and other values are counted, never shown.

**Family.** A path that names Hawk or DFIR-O365RC output (valkyrie_ir.m365.recognize) is recognized only. A file
whose first character is ``{`` is a Graph list: of auditLogQuery records (read by the UAL reader) when its
``@odata.context`` names them or its records hold ``auditData`` or the ``@odata.type`` of ``auditLogRecord``, else of
sign-ins or directory audits, told by ``@odata.context`` or, without it, by the time key of its records
(``createdDateTime``, ``activityDateTime``); any other file (a CSV, or a JSON array such as a Management Activity API
content blob) is read by the UAL reader, unless its header names the columns that recognize a message trace report
(``origin_timestamp`` and ``Recipient_status``, valkyrie_ir.m365.trace) and no ``AuditData``: such a file is read as
``exo-message-trace``. ``--source`` states the family instead. ``--query-object`` names the saved
query object of a file of auditLogQuery records, read as intake reads it.

**Exit codes**: 0 read with nothing to report; 1 read with a warning (a cap reached, a cap not evaluable, rejects,
fields not read as written, evolvable enums that may be masked) or recognized only; 3 not read (no shape fits, or
the file is unreadable), with the reason.
"""

from valkyrie_ir.m365 import entra, recognize, snapshot, trace, ual

FAMILIES = ("m365-ual", entra.SIGNIN_SOURCE, entra.AUDIT_SOURCE, trace.SOURCE, snapshot.SOURCE)


class InspectError(ValueError):
    """A file inspect cannot read; the message says why."""


def _family(path, comp, encoding, label) -> str:
    from valkyrie_ir import intake as driver, textio  # noqa: F401
    from valkyrie_ir.m365 import graph, pack
    head = driver._head_bytes(path, comp, 4096, label)
    # as intake decides (valkyrie_ir.m365.pack.read_file): a character cut at the end of the bytes read does not
    # change the answer
    lead = ual.lead_character(head, encoding)
    if lead != "{":   # a CSV, or a JSON array: a Management Activity API content blob is read by the UAL reader
        if lead != "[" and _trace_header(head, encoding):
            return trace.SOURCE
        return "m365-ual"
    full = "".join(textio.decode_lines(pack._chunks(path, comp, label), encoding))
    try:
        _, pages = graph.read_pages(full)
    except graph.GraphError as e:
        raise InspectError(f"the file holds JSON that is not a Graph list response body ({e}); no parser in this "
                           f"version reads the JSON UAL shapes or the Entra portal and Microsoft-Extractor-Suite "
                           f"downloads") from None
    if any(ual.records_context(p.context) for p in pages) or any(
            isinstance(r, dict) and ("auditData" in r or r.get("@odata.type") == ual.RECORD_TYPE)
            for p in pages for r in p.values):
        return "m365-ual"
    for p in pages:
        c = graph.parse_context(p.context)
        if c is not None:
            if snapshot.kind_of_resource(c.resource) is not None:
                return snapshot.SOURCE
            if c.resource.lower() == "auditlogs/signins":
                return entra.SIGNIN_SOURCE
            if c.resource.lower() == "auditlogs/directoryaudits":
                return entra.AUDIT_SOURCE
    keys = {k for p in pages for r in p.values if isinstance(r, dict) for k in r}
    if "createdDateTime" in keys and "activityDateTime" not in keys:
        return entra.SIGNIN_SOURCE
    if "activityDateTime" in keys and "createdDateTime" not in keys:
        return entra.AUDIT_SOURCE
    raise InspectError("a Graph list whose @odata.context names neither auditLogs/signIns nor auditLogs/directoryAudits "
                       "and whose records do not tell which; give --source")


def _trace_header(head: bytes, encoding) -> bool:
    """Whether the first line of a CSV names the columns that recognize a message trace report
    (valkyrie_ir.m365.trace.SIGNATURE); a header without AuditData is never a UAL export."""
    import csv
    from valkyrie_ir import textio
    d = textio.Decoding()
    try:
        skip = textio.detect(head, encoding, d)
    except textio.TextError:
        return False
    text = head[skip:].decode(d.encoding, "ignore")
    first = text.splitlines()[0] if text else ""
    try:
        names = {h.lower() for h in next(csv.reader([first]), [])}
    except csv.Error:
        return False
    return all(x in names for x in trace.SIGNATURE) and "auditdata" not in names


def _states(field_states: dict, fields_shown) -> list[str]:
    out = []
    for f in fields_shown:
        c = field_states.get(f)
        if c:
            out.append(f"  {f}: " + ", ".join(f"{s} {n:,}" for s, n in c.items()))
    return out


def inspect(path, *, source=None, shape=None, encoding=None, prefer_header=None, request=None,
            query_object=None, assume_tz=None, command=None, powershell_session=None) -> tuple:
    """(lines, warnings, exit code) for one file (module docstring). Raises InspectError for a file not read."""
    from valkyrie_ir import intake as driver
    from valkyrie_ir.m365 import pack
    from valkyrie_ir.m365.entra import intake as entra_intake
    from valkyrie_ir.sendgrid.schema import shown_name
    label = str(path)
    import os
    # the folder names around the file count, as they do for intake: the path is made absolute first
    found = recognize.recognize(os.path.abspath(label), recognize.siblings_of(path))
    if found is not None:
        collector, reason = found
        return ([f"recognized only: {collector} output ({recognize.LICENSES[collector]} license)",
                 f"  {reason}", "  intake records it with role recognized, hashed and not parsed; nothing is read"],
                [f"the file is {collector} output and is not parsed"], 1)
    comp = driver._compression(path)
    if comp == "zip":
        raise InspectError("a zip is not read by the Microsoft 365 source types; extract a copy and inspect its files")
    try:
        family = source or (snapshot.SOURCE if command is not None else _family(path, comp, encoding, label))
        if family not in FAMILIES:
            raise InspectError(f"--source {family}: inspect reads {', '.join(FAMILIES)}")
        # the options intake would refuse for this family are refused here as intake refuses them
        pack.READER.check_options({"source": family, "shape": shape, "prefer_header": prefer_header,
                                   "request": request, "query_object": query_object, "assume_tz": assume_tz,
                                   "command": command, "powershell_session": powershell_session, "_files": 1})
        if family == "m365-ual":
            got = pack.read_file(path, comp, encoding, shape, label)
            facts = None
            if query_object is not None:
                try:
                    with open(query_object, "rb") as fh:
                        data = fh.read(driver.MAX_SIDECAR_BYTES + 1)
                except OSError as x:
                    raise InspectError(f"--query-object: cannot read ({x})") from None
                if len(data) > driver.MAX_SIDECAR_BYTES:
                    raise InspectError(f"--query-object: larger than {driver.MAX_SIDECAR_BYTES:,} bytes")
                try:
                    facts = ual.read_query_object(data)
                except ual.QueryObjectError as x:
                    raise InspectError(f"--query-object: {x}") from None
            e = pack.entry_keys(got, {"shape": shape, "request": request, "query_object": query_object,
                                      "_query_facts": facts})
            e["evidence_id"] = 0
            e["tenant_ids"] = sorted(got["tenant_ids"])
            mapped = [shown_name(c) for c in e["columns_mapped"]]
            unmapped = [shown_name(c) for c in e["columns"] if c not in e["columns_mapped"]]
            lines = [f"family m365-ual, shape {e['shape']} ({e['shape_status']}), collector {e['collector']} "
                     f"({e['collector_basis']})",
                     (f"columns mapped: {', '.join(mapped)} (AuditData read as JSON by the Management Activity API "
                      f"common schema); kept unmapped in raw: {', '.join(unmapped) or 'none'}" if e["columns_mapped"]
                      else "the auditData of each auditLogRecord read as an audit record of the Management Activity "
                           "API common schema" if e["shape"] == ual.QUERY
                      else "each element of the array read as an audit record of the Management Activity API common "
                           "schema"),
                     f"{e['records_parsed']:,} records ({e['records_audit_data_not_read']:,} whose AuditData was not "
                     f"read), {e['records_rejected']:,} rows rejected",
                     f"time span (CreationTime, recorded) {e['observed_first_utc'] or 'none'} to "
                     f"{e['observed_last_utc'] or 'none'}",
                     f"cap state {e['cap_state']}: " + "; ".join(e["cap_basis"]),
                     f"tenant IDs named by the records: {len(e['tenant_ids']):,}",
                     "field states over every record:"]
            if e["shape"] == ual.QUERY:
                lines[2:2] = pack.query_lines(e)
            lines += _states(e["field_states"], list(ual.CSV_FIELDS) + [f.name for f in ual.FIELD_MAP.fields]
                             + sorted(f for f in e["field_states"] if f.startswith("rt") and "_" in f))
            if e.get("security_record_types"):
                lines.append("security record types: " + ", ".join(f"{k}: {n:,}" for k, n in
                                                                    e["security_record_types"].items()))
            w, _ = pack._ual_intake_warnings(e)
        elif family == snapshot.SOURCE:
            from valkyrie_ir.m365.snapshot import intake as snap_intake
            opts = {"encoding_stated": encoding, "shape": shape, "request": request, "command": command,
                    "powershell_session": powershell_session,
                    "collected_utc": "x"}
            got = snap_intake.read_file(path, comp, opts, label, "0" * 64)
            e = snap_intake.entry_keys(got, opts)
            e["evidence_id"], e["source_type"] = 0, family
            del e["snapshot"], e["snapshot_basis"]
            r = got["read"]
            lines = [f"family {family}, shape {e['shape']} ({e['shape_status']}), snapshot kind {e['snapshot_kind']} "
                     f"({e['snapshot_kind_basis']}), collector {e['collector']} ({e['collector_basis']})"
                     + (f", API version {e['api_version']}" if e.get("api_version") else ""),
                     "properties read: " + ", ".join(f"{shown_name(prop)}->{name}"
                                                    for name, prop, _ in snapshot.PROPS[r.kind]),
                     f"{e['records_parsed']:,} objects in {e['responses']:,} response(s) ({e['layout']}), "
                     f"{e['records_rejected']:,} rejected",
                     f"completeness {e['completeness']}: {e['completeness_reason']}",
                     f"tenant IDs named by the objects: {len(e['tenant_ids']):,}",
                     "field states over every object:"]
            lines += _states(e["field_states"], [name for name, _, _ in snapshot.PROPS[r.kind]])
            w, _ = snap_intake.intake_warnings(e)
        elif family == trace.SOURCE:
            from valkyrie_ir.m365.trace import intake as trace_intake
            opts = {"encoding_stated": encoding, "shape": shape, "assume_tz": assume_tz,
                    "assume_tz_explicit": assume_tz is not None}
            got = trace_intake.read_file(path, comp, opts, label)
            e = trace_intake.entry_keys(got, opts)
            e["evidence_id"], e["source_type"], e["collected_utc"] = 0, family, "x"
            lines = [f"family {family}, shape {e['shape']} ({e['shape_status']}), collector {e['collector']} "
                     f"({e['collector_basis']})",
                     "columns mapped: " + ", ".join(f"{shown_name(c)}->{f.name}" for f in trace.FIELD_MAP.fields
                                                     for c in [got["columns"][f.source]] if c is not None),
                     f"documented columns not in the file: {', '.join(e['columns_missing']) or 'none'}",
                     f"{e['records_parsed']:,} rows, {e['records_rejected']:,} rejected",
                     f"time span (origin_timestamp, occurred) {e['observed_first_utc'] or 'none'} to "
                     f"{e['observed_last_utc'] or 'none'}",
                     f"cap state {e['cap_state']}: " + "; ".join(e["cap_basis"]),
                     f"sender and recipient addresses read: {e['identity_observations']:,} (counted, never shown)",
                     "field states over every record:"]
            lines += _states(e["field_states"], [f.name for f in trace.FIELD_MAP.fields])
            w, _ = trace_intake.intake_warnings(e)
        else:
            opts = {"encoding_stated": encoding, "shape": shape, "prefer_header": prefer_header, "request": request}
            got = entra_intake.read_file(path, comp, family, opts, label)
            e = entra_intake.entry_keys(got, opts, family)
            e["evidence_id"], e["source_type"] = 0, family
            sh = entra.SHAPES_BY_NAME[e["shape"]]
            lines = [f"family {family}, shape {e['shape']} ({e['shape_status']}), API version {e['api_version']} "
                     f"({e['api_version_basis']}), collector {e['collector']} ({e['collector_basis']})",
                     "keys mapped: " + ", ".join(f"{shown_name(f.source)}->{f.name}" for f in sh.fmap.fields),
                     f"{e['records_parsed']:,} records in {e['response_bodies']:,} response bod"
                     f"{'y' if e['response_bodies'] == 1 else 'ies'} ({e['layout']}), {e['records_rejected']:,} "
                     f"rejected",
                     f"time span (occurred) {e['observed_first_utc'] or 'none'} to {e['observed_last_utc'] or 'none'}",
                     f"cap state {e['cap_state']}: " + "; ".join(e["cap_basis"]),
                     f"Prefer: include-unknown-enum-members: {e['prefer_unknown_enums']} "
                     f"({e['prefer_unknown_enums_basis']})",
                     f"home tenant IDs named: {len(e['home_tenant_ids']):,}; resource tenant IDs named: "
                     f"{len(e['resource_tenant_ids']):,}",
                     "field states over every record:"]
            lines += _states(e["field_states"], [f.name for f in sh.fmap.fields])
            w, _ = entra_intake.intake_warnings(e)
            w = [x for x in w if "no --collected-utc" not in x]
    except driver.IntakeError as x:
        msg = str(x).replace(". Nothing was changed.", "")
        raise InspectError(msg[len(label) + 2:] if msg.startswith(label + ": ") else msg) from None
    w = [x.replace("evidence 0: ", "").replace("evidence 0 ", "the file ").replace("they are stored in", "intake stores them in")
         .replace("they are stored and counted", "intake stores and counts them")
         for x in w]
    return [pack.safe(x) for x in lines], [pack.safe(x) for x in w], 1 if w else 0
