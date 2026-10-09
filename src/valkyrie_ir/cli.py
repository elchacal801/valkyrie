"""valkyrie-ir command line.

    valkyrie-ir case init CASE_DIR [--case-id ID] [--evidence-dir DIR ...]
    valkyrie-ir intake CASE_DIR FILE ... --source sendgrid-activity-csv|sendgrid-stats-json [options]
    valkyrie-ir sendgrid inspect FILE [--map COLUMN=FIELD ...]
    valkyrie-ir sendgrid report CASE_DIR [--top N]
    valkyrie-ir verify CASE_DIR

Every command runs offline. Commands that change a case append an entry to the case's hash-chained audit log.
"""

import argparse
import os
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from valkyrie_ir import __version__, audit
from valkyrie_ir.case import Case, CaseError
from valkyrie_ir.hashing import sha256_file

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

EXIT_OK, EXIT_FAIL, EXIT_ERROR = 0, 1, 3


def _print(msg: str = "") -> None:
    print(msg, flush=True)


def _warn(msg: str) -> None:
    print(f"WARNING: {msg}", file=sys.stderr, flush=True)


@contextmanager
def case_lock(case: Case):
    lock = case.guard_output(case.logs_dir / ".valkyrie.lock")
    with open(lock, "a+") as f:
        if fcntl is not None:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise CaseError("another valkyrie-ir command is running on this case") from None
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def _outputs(paths) -> list[dict]:
    return [{"path": str(p), "sha256": sha256_file(p)[0]} for p in paths]


def _parse_maps(items) -> dict[str, str]:
    out = {}
    for item in items or []:
        if "=" not in item:
            raise CaseError(f"--map {item!r}: expected COLUMN=FIELD (FIELD '-' leaves the column unmapped)")
        col, field = item.rsplit("=", 1)
        out[col] = field.strip()
    return out


# ----- commands ---------------------------------------------------------------------------------------------------

def cmd_case_init(args) -> int:
    case = Case.init(args.case_dir, args.case_id, args.evidence_dir or [])
    audit.append(case.audit_path, "case init", args._argv, outputs=_outputs([case.root / "case.json"]),
                 result={"case_id": case.data["case_id"]})
    _print(f"Case {case.data['case_id']} created at {case.root}")
    _print(f"Put exports in {case.evidence_dir} and make them read-only (chmod -R a-w {case.evidence_dir}).")
    return EXIT_OK


def cmd_intake(args) -> int:
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import ingest

    case = Case.open(args.case_dir)
    if args.expected_sha256 and len(args.files) != 1:
        raise CaseError("--expected-sha256 applies to a single file; intake files one at a time")
    opts = {
        "source": args.source,
        "requested_start": ingest.parse_utc(args.requested_start, "--requested-start"),
        "requested_end": ingest.parse_utc(args.requested_end, "--requested-end"),
        "filter": args.filter,
        "received_from": args.received_from,
        "note": args.note,
        "assume_tz": args.assume_tz,
        "overrides": _parse_maps(args.map),
        "delimiter": args.delimiter,
        "expected_sha256": args.expected_sha256,
        "max_uncompressed_bytes": int(args.max_uncompressed_gb * 1024 ** 3),
    }
    if opts["requested_start"] and opts["requested_end"] and opts["requested_start"] >= opts["requested_end"]:
        raise CaseError("--requested-start must be before --requested-end")
    with case_lock(case):
        before = len(case.evidence)
        con = store.connect(case)
        try:
            added = ingest.intake(case, con, [Path(f) for f in args.files], opts)
            con.execute("CHECKPOINT")
        except Exception as exc:
            partial = case.evidence[before:]
            audit.append(case.audit_path, "intake (failed)", args._argv,
                         inputs=[{"path": e["path"], "sha256": e["sha256"]} for e in partial],
                         outputs=_outputs([case.root / "case.json"]),
                         result={"error": str(exc), "evidence_added_before_failure": [e["evidence_id"] for e in partial]})
            raise
        finally:
            con.close()
        audit.append(case.audit_path, "intake", args._argv,
                     inputs=[{"path": e["path"], "sha256": e["sha256"]} for e in added],
                     outputs=_outputs([case.root / "case.json"]),
                     result={"evidence": [{k: e.get(k) for k in ("evidence_id", "role", "records_parsed",
                                                                  "records_rejected", "ts_unparsed")}
                                          for e in added]})
    for e in added:
        _print(f"Evidence {e['evidence_id']}: {e['path']}")
        _print(f"  SHA-256 {e['sha256']}  ({e['size_bytes']:,} bytes)  {e['custody']}")
        if e.get("role") == "parsed" and e["source_type"] == "sendgrid-activity-csv":
            _print(f"  {e['records_parsed']:,} records parsed, {e['records_rejected']:,} rejected, "
                   f"{e['ts_unparsed']:,} without a parseable timestamp")
            _print(f"  time span {e['ts_min_utc']} to {e['ts_max_utc']}")
            _print(f"  columns mapped: " + ", ".join(f"{c}->{f}" for f, c in e["column_map"].items()))
            if e["fields_not_in_export"]:
                _print(f"  fields not in this export: {', '.join(e['fields_not_in_export'])}")
            if e["records_rejected"]:
                _warn(f"evidence {e['evidence_id']}: {e['records_rejected']:,} record(s) could not be parsed; "
                      f"they are listed in the report and kept in the store")
            if e["records_parsed"] + e["records_rejected"] == 1_000_000:
                _warn(f"evidence {e['evidence_id']} holds exactly 1,000,000 records: the export cap. It is "
                      f"truncated.")
        elif e.get("role") == "parsed":
            _print(f"  {e['stats_rows']:,} statistics values over {e['days']:,} day(s)")
        if e.get("writable_at_intake"):
            _warn(f"{e['path']} is writable; make evidence read-only (chmod a-w)")
    return EXIT_OK


def cmd_sendgrid_inspect(args) -> int:
    from valkyrie_ir.sendgrid import ingest
    from valkyrie_ir.sendgrid.schema import ALIASES, map_columns

    p = Path(args.file)
    comp = ingest._compression(p)
    if comp == "zip":
        raise CaseError("inspect reads CSV or CSV.gz files; for a zip, intake it (members are extracted into the "
                        "case) or list it with 'unzip -l'")
    header = ingest.read_header(p, comp, args.delimiter)
    try:
        mapping, notes = map_columns(header, _parse_maps(args.map))
    except ValueError as e:
        raise CaseError(str(e)) from None
    _print(f"{p}  ({comp if comp != 'none' else 'uncompressed'}; {len(header)} columns; values are not read)")
    for c in header:
        _print(f"  {c!r:40} {notes[c]}")
    missing = [f for f in ALIASES if f not in mapping]
    _print(f"Fields not found: {', '.join(missing) or 'none'}")
    if "ts" not in mapping:
        _print("No timestamp column was recognised; pass --map COLUMN=ts to intake.")
        return EXIT_FAIL
    return EXIT_OK


def cmd_sendgrid_report(args) -> int:
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import analyze, report

    case = Case.open(args.case_dir)
    with case_lock(case):
        con = store.connect(case)
        try:
            a = analyze.analyze(case, con, top=args.top)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            outs = report.write_outputs(case, a, stamp)
            con.execute("CHECKPOINT")
        finally:
            con.close()
        audit.append(case.audit_path, "sendgrid report", args._argv,
                     inputs=[{"path": e["path"], "sha256": e["sha256"]} for e in case.evidence],
                     outputs=_outputs(outs), result={"records": a["summary"]["totals"]["records"]})
    md = [o for o in outs if o.suffix == ".md"][0]
    _print(f"Report: {md}")
    _print(f"JSON:   {md.with_suffix('.json')}")
    _print(f"Tables: {outs[0].parent}")
    for c in a["coverage"]:
        for f in c["findings"]:
            _warn(f"evidence {c['evidence_id']}: {f}")
    return EXIT_OK


def cmd_verify(args) -> int:
    from valkyrie_ir import store

    case = Case.open(args.case_dir)
    problems: list[str] = []
    ok, n, chain = audit.verify(case.audit_path)
    problems += [f"audit log: {p}" for p in chain]
    _print(f"Audit log: {n} entries, chain {'intact' if ok else 'BROKEN'}")
    for e in case.evidence:
        src = e.get("extracted_path") or e.get("realpath") or e.get("path")
        if not src or not os.path.exists(src):
            problems.append(f"evidence {e['evidence_id']}: file missing ({src})")
            continue
        sha, _ = sha256_file(Path(src))
        status = "ok" if sha == e["sha256"] else "MISMATCH"
        if sha != e["sha256"]:
            problems.append(f"evidence {e['evidence_id']}: SHA-256 is now {sha}, recorded {e['sha256']}")
        _print(f"Evidence {e['evidence_id']}: {status}  {src}")
    if case.db_path.exists():
        con = store.connect(case, read_only=True)
        try:
            counts = dict(con.execute("SELECT evidence_id, count(*) FROM sg_event GROUP BY 1").fetchall())
        finally:
            con.close()
        known = {e["evidence_id"]: e for e in case.evidence}
        for eid, cnt in counts.items():
            if eid not in known:
                problems.append(f"store: {cnt:,} records for evidence {eid}, which is not in the manifest")
            elif known[eid].get("records_parsed") != cnt:
                problems.append(f"store: evidence {eid} has {cnt:,} records, manifest says "
                                f"{known[eid].get('records_parsed')}")
        for eid, e in known.items():
            if e.get("role") == "parsed" and e.get("source_type") == "sendgrid-activity-csv" and eid not in counts \
                    and e.get("records_parsed"):
                problems.append(f"store: no records for evidence {eid}; rebuild the case")
    for path, sha in audit.recorded_outputs(case.audit_path).items():
        if not os.path.exists(path):
            problems.append(f"output missing since it was recorded: {path}")
        elif sha256_file(Path(path))[0] != sha:
            problems.append(f"output changed since it was recorded: {path}")
    for p in problems:
        _print(f"PROBLEM: {p}")
    _print("Verification " + ("passed" if not problems else f"FAILED ({len(problems)} problem(s))"))
    return EXIT_OK if not problems else EXIT_FAIL


# ----- parser -----------------------------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="valkyrie-ir", description=(
        "Offline, evidence-preserving analysis of exported SaaS logs (SendGrid first)."))
    p.add_argument("--version", action="version", version=f"valkyrie-ir {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    case = sub.add_parser("case", help="create a case").add_subparsers(dest="case_command", required=True)
    ci = case.add_parser("init", help="create the case layout and manifest")
    ci.add_argument("case_dir")
    ci.add_argument("--case-id")
    ci.add_argument("--evidence-dir", action="append", help="another directory to protect from writes")
    ci.set_defaults(func=cmd_case_init)

    it = sub.add_parser("intake", help="hash and parse exports into the case")
    it.add_argument("case_dir")
    it.add_argument("files", nargs="+")
    it.add_argument("--source", required=True, choices=["sendgrid-activity-csv", "sendgrid-stats-json"])
    it.add_argument("--requested-start", help="start of the window the export was asked for (ISO 8601, UTC if no offset)")
    it.add_argument("--requested-end", help="end of the window the export was asked for")
    it.add_argument("--filter", help="the exact filter or query used to make the export (e.g. the API key filter)")
    it.add_argument("--received-from", help="who supplied the file (e.g. SendGrid support ticket 12345)")
    it.add_argument("--note")
    it.add_argument("--assume-tz", default="UTC", help="time zone for timestamps without an offset (default UTC)")
    it.add_argument("--map", action="append", metavar="COLUMN=FIELD", help="map an export column to a field")
    it.add_argument("--delimiter", default=",")
    it.add_argument("--expected-sha256", help="collection-time hash to check the file against")
    it.add_argument("--max-uncompressed-gb", type=float, default=200.0, help="limit for zip members (default 200)")
    it.set_defaults(func=cmd_intake)

    sg = sub.add_parser("sendgrid", help="SendGrid analyses").add_subparsers(dest="sg_command", required=True)
    si = sg.add_parser("inspect", help="show how an export's columns map, without reading any values")
    si.add_argument("file")
    si.add_argument("--map", action="append", metavar="COLUMN=FIELD")
    si.add_argument("--delimiter", default=",")
    si.set_defaults(func=cmd_sendgrid_inspect)
    sr = sg.add_parser("report", help="coverage, timeline, sources, content and outcomes report")
    sr.add_argument("case_dir")
    sr.add_argument("--top", type=int, default=25, help="rows per table in the Markdown report (CSV has all)")
    sr.set_defaults(func=cmd_sendgrid_report)

    vf = sub.add_parser("verify", help="re-hash evidence and outputs and check the audit chain")
    vf.add_argument("case_dir")
    vf.set_defaults(func=cmd_verify)
    return p


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(argv)
    args._argv = argv
    try:
        return args.func(args)
    except CaseError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
