"""valkyrie-ir command line. Every command except 'sendgrid enrich-run' runs offline; commands that change a case, and
'show', append to its audit log."""

import argparse
import json
import os
import shlex
import signal
import sys
import traceback
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from valkyrie_ir import __version__, audit
from valkyrie_ir.case import Case, CaseError, _inside, _real
from valkyrie_ir.hashing import sha256_file

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

EXIT_OK, EXIT_ATTENTION, EXIT_USAGE, EXIT_ERROR, EXIT_UNEXPECTED, EXIT_INTERRUPTED = 0, 1, 2, 3, 4, 130

DESCRIPTION = """VALKYRIE: offline, evidence-preserving incident response and threat-intelligence analysis on
evidence already collected.

available source pack: sendgrid (Email Activity CSV exports and Stats API JSON)
planned sources by track: https://github.com/elchacal801/valkyrie/blob/master/docs/roadmap.md"""

EPILOG = """workflow (sendgrid source pack):
  1. valkyrie-ir case init CASE_DIR
  2. copy the exports into CASE_DIR/evidence/ and make them read-only (chmod -R a-w CASE_DIR/evidence)
  3. valkyrie-ir sendgrid inspect FILE          (shows how the columns map; reads no values)
  4. valkyrie-ir intake CASE_DIR FILE --source sendgrid-activity-csv \\
         --requested-start ... --requested-end ... --filter "exact export filter"
     (give the window and filter the export was made with; repeat for each export with its own window
     or filter, and intake Stats API JSON with --source sendgrid-stats-json)
  5. valkyrie-ir sendgrid report CASE_DIR       (read section 1 of the report first)
  6. valkyrie-ir verify CASE_DIR                (before sharing anything)
  if an intake was killed or the machine lost power: valkyrie-ir case repair CASE_DIR

exit codes:
  0  done
  1  done, but something needs attention: warnings were printed, verification failed, 'sendgrid report'
     found no activity to analyze, 'sendgrid inspect' found no timestamp column, 'case repair' changed
     the case (with --dry-run: found something to repair), or 'references check --exit-code' found a
     referenced unit or section that changed or is gone
  2  usage error
  3  error: the failing step changed nothing (in a multi-file intake, the files before it stay in the case
     and are listed; re-running the same command skips them)
  4  unexpected error (a bug or an environment problem); run 'valkyrie-ir verify' on the case
  130 interrupted by Ctrl-C (129 by SIGHUP, 143 by SIGTERM)
"""

MANIFEST_KEY = "case.json"
NO_RECIPIENT_COLUMN_HELP = ("go on although an activity export has no column mapped to the recipient field 'email': "
                            "recipient masking and the privacy gate cannot cover its recipients, and every From local "
                            "part is shown as <masked>")
_SIGNAL: list = [None]


class Interrupted(KeyboardInterrupt):
    """SIGTERM or SIGHUP, raised like Ctrl-C so that the interrupted command cleans up and records the failure."""

    def __init__(self, signum: int):
        super().__init__(signum)
        self.signum = signum


@contextmanager
def _signal_handlers():
    def handler(signum, frame):
        _SIGNAL[0] = signum
        raise Interrupted(signum)

    old = {}
    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            old[sig] = signal.signal(sig, handler)
        except ValueError:   # not the main thread
            pass
    try:
        yield
    finally:
        for sig, h in old.items():
            signal.signal(sig, h)


def _print(msg: str = "") -> None:
    print(msg, flush=True)


def _warn(msg: str) -> None:
    print(f"WARNING: {msg}", file=sys.stderr, flush=True)


def _note(msg: str) -> None:
    print(f"NOTE: {msg}", file=sys.stderr, flush=True)


@contextmanager
def case_lock(case: Case):
    lock = case.guard_output(case.logs_dir / ".valkyrie.lock")
    with open(lock, "a+") as f:
        if fcntl is not None:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise CaseError("another valkyrie-ir command is running on this case; wait for it to finish") from None
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)


def _outputs(case: Case, paths) -> list[dict]:
    """{path, sha256} for each output; paths inside the case are recorded relative to its root."""
    return [{"path": case.rel(p), "sha256": sha256_file(Path(p))[0]} for p in paths]


def _audit(case: Case, command: str, argv: list, **kw) -> dict:
    case.guard_output(case.audit_path)
    if any(o.get("path") == MANIFEST_KEY for o in kw.get("outputs") or []):
        case.snapshot_manifest()   # so that 'case repair' can show and restore this state
    try:
        return audit.append(case.audit_path, command, argv, **kw)
    except audit.AuditError as e:
        raise CaseError(str(e)) from None


def _key(case: Case):
    """Map a recorded path to its key in this case: absolute paths inside the case become case-relative."""
    def norm(p: str) -> str:
        return case.rel(p) if os.path.isabs(p) else p
    return norm


def _recorded_manifest_sha(case: Case) -> str | None:
    return audit.recorded_outputs(case.audit_path, _key(case)).get(MANIFEST_KEY)


def _open_for_write(case_dir) -> Case:
    """Open a case for a command that changes it: the audit log must be intact and case.json unchanged since the
    last command recorded it."""
    case = Case.open(case_dir)
    case.guard_output(case.audit_path)
    try:
        entries = audit.entries(case.audit_path)
    except audit.AuditError as e:
        raise CaseError(str(e)) from None
    recorded = _recorded_manifest_sha(case)
    if recorded is None and entries:
        raise CaseError(f"the audit log of {case.root} does not record its case.json (a log from another case, or "
                        f"a case moved or copied after its log recorded absolute paths). Run "
                        f"'valkyrie-ir verify'; to continue, create a new case and intake the evidence again.")
    if recorded and recorded != case.manifest_sha256():
        raise CaseError(f"{case.manifest_path} changed outside valkyrie-ir since the last command recorded it. If "
                        f"an intake was killed "
                        f"or the machine lost power, run 'valkyrie-ir case repair {case.root}', which shows what "
                        f"changed and restores the last recorded state. Otherwise run 'valkyrie-ir verify'; use "
                        f"'valkyrie-ir evidence annotate' to change evidence metadata.")
    return case


def _parse_maps(items) -> dict[str, str]:
    out = {}
    for item in items or []:
        if "=" not in item:
            raise CaseError(f"--map {item!r}: expected COLUMN=FIELD (FIELD '-' leaves the column unmapped)")
        col, field = item.rsplit("=", 1)
        if col in out:
            raise CaseError(f"--map names column {col!r} more than once")
        out[col] = field.strip()
    return out


def _positive_int(v: str) -> int:
    try:
        n = int(v)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{v!r} is not a whole number") from None
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def _head_line(case: Case) -> str:
    seq, h = audit.head(case.audit_path)
    return f"Audit head: entry {seq}, {h}"


def _parsed_ids(case: Case) -> list[int]:
    return [e["evidence_id"] for e in case.evidence if e.get("role") == "parsed"]


def _orphan_summary(found: dict) -> dict:
    return {table: {str(k): v for k, v in rows.items()} for table, rows in found.items()}


# ----- commands ---------------------------------------------------------------------------------------------------

def cmd_case_init(args) -> int:
    case = Case.init(args.case_dir, args.case_id, args.evidence_dir or [])
    _audit(case, "case init", args._argv, outputs=_outputs(case, [case.manifest_path]),
           result={"case_id": case.data["case_id"], "case_root": str(case.root)})
    _print(f"Case {case.data['case_id']} created at {case.root}")
    _print(f"Next: copy the exports into {case.evidence_dir}, make them read-only "
           f"(chmod -R a-w {case.evidence_dir}), then run 'valkyrie-ir sendgrid inspect FILE' and "
           f"'valkyrie-ir intake {case.root} FILE --source sendgrid-activity-csv ...'.")
    _print(_head_line(case))
    return EXIT_OK


def _intake_warnings(e: dict, opts: dict) -> tuple[list[str], list[str]]:
    """(warnings, notes) for one manifest entry after intake."""
    from valkyrie_ir.sendgrid.ingest import ACK_KEY, not_parsed_advice
    from valkyrie_ir.sendgrid.schema import ACTIVITY_CSV_CAP

    w, notes = [], []
    role = e.get("role")
    if role in ("member-not-parsed", "member-skipped", "member-duplicate"):
        msg = f"evidence {e['evidence_id']} ({e['path']}) was not parsed: {e.get('reason')}"
        if e.get(ACK_KEY):
            return w, [msg + " (acknowledged as not needed with 'evidence annotate --acknowledge-not-parsed')"]
        if role == "member-not-parsed":
            msg += ". " + not_parsed_advice(e)
        return [msg], notes
    if role != "parsed":
        return w, notes
    eid = e["evidence_id"]
    if e["source_type"] == "sendgrid-stats-json":
        if not e.get("stats_rows"):
            w.append(f"evidence {eid}: the statistics file holds no values (empty response or wrong date range)")
        if e.get("stats_repeated_values"):
            w.append(f"evidence {eid}: {e['stats_repeated_values']} value(s) repeat a day, scope and metric inside "
                     f"the file (for example two pulls joined into one). They were not added together: the highest "
                     f"is used and every value is listed in the manifest (stats_repeats)")
        basis = e.get("aggregated_by_basis") or ""
        steps = e.get("date_steps_days") or []
        if basis.startswith("detected") and e.get("aggregated_by") != "day":
            w.append(f"evidence {eid}: {basis[len('detected: '):]}, so the file is taken as {e['aggregated_by']}ly "
                     f"buckets and not compared with daily activity. If the pull was daily, record it with "
                     f"'valkyrie-ir evidence annotate CASE {eid} --aggregated-by day'")
        elif e.get("aggregated_by") == "day" and steps and min(steps) >= 7:
            w.append(f"evidence {eid}: dates are a week or more apart although the file was intaken as daily; if "
                     f"the pull was not daily, record it with 'valkyrie-ir evidence annotate CASE {eid} "
                     f"--aggregated-by week|month'")
        elif e.get("aggregated_by") == "day" and basis.startswith("--aggregated-by") and \
                e.get("aggregated_by_detected") in ("week", "month"):
            w.append(f"evidence {eid}: --aggregated-by day was given, but the file looks "
                     f"{e['aggregated_by_detected']}ly")
        if basis.startswith("assumed"):
            notes.append(f"evidence {eid}: the file holds {e.get('days', 0)} date bucket(s), so whether the pull was "
                         f"daily, weekly or monthly cannot be told from it; it is taken as daily. If the pull was "
                         f"not aggregated_by=day, record it with 'valkyrie-ir evidence annotate CASE {eid} "
                         f"--aggregated-by week|month'")
        return w, notes
    parsed = e["records_parsed"]
    implausible = e.get("ts_implausible", 0)
    if parsed == 0:
        w.append(f"evidence {eid} holds no records")
    elif e["ts_unparsed"] + implausible >= parsed:
        w.append(f"evidence {eid}: no record has a usable timestamp; check the timestamp column, --ts-format and "
                 f"--assume-tz (start a new case to re-intake)")
    if implausible:
        rng = e.get("ts_plausible_range") or {}
        w.append(f"evidence {eid}: {implausible:,} timestamp(s) parse to a time before {rng.get('from_utc')} or after "
                 f"{rng.get('to_utc')} (placeholders such as 1970-01-01, or a misread format). They are kept "
                 f"verbatim in ts_raw but not used as times (ts_utc is empty)")
    if e["records_rejected"]:
        w.append(f"evidence {eid}: {e['records_rejected']:,} record(s) could not be parsed; they are listed by "
                 f"physical line in the report and kept in the store")
    if e.get("records_rejected_invalid_encoding"):
        w.append(f"evidence {eid}: {e['records_rejected_invalid_encoding']:,} record(s) are not valid UTF-8; if "
                 f"Excel re-saved the file, start a new case and intake it with --encoding cp1252")
    acc = e.get("line_accounting") or {}
    if e.get("lines_unaccounted"):
        detail = []
        if acc.get("suspected_swallowed_records"):
            detail.append(f"{acc['suspected_swallowed_records']:,} line(s) inside values look like separate "
                          f"records (first at line {(acc.get('suspected_swallowed_lines') or ['?'])[0]})")
        if acc.get("residual"):
            detail.append(f"{abs(acc['residual']):,} line(s) are not accounted for")
        w.append(f"evidence {eid}: {'; '.join(detail) or 'lines are not accounted for'}. Records were probably "
                 f"swallowed by an unclosed quote (accepted with --accept-unaccounted-lines); the file may hold up "
                 f"to {e.get('records_upper_bound', parsed):,} records")
    total = parsed + e["records_rejected"]
    upper = e.get("records_upper_bound", total)
    if total == ACTIVITY_CSV_CAP:
        w.append(f"evidence {eid} holds exactly {ACTIVITY_CSV_CAP:,} records: the export cap. It is truncated.")
    elif upper >= ACTIVITY_CSV_CAP * 0.99 and e.get("lines_unaccounted"):
        w.append(f"evidence {eid}: with the unaccounted lines the file may hold {upper:,} records, so it may have "
                 f"reached the {ACTIVITY_CSV_CAP:,}-event export cap; treat it as possibly truncated")
    if e.get("key_fields_not_in_export"):
        unmapped = [c for c, note in e.get("column_notes", {}).items() if note.startswith("not mapped")]
        w.append(f"evidence {eid}: no column for {', '.join(e['key_fields_not_in_export'])}. Unmapped columns: "
                 f"{', '.join(unmapped) or 'none'}. If one of them holds the field, start a new case and intake with "
                 f"--map 'COLUMN=field'.")
    if e.get("duplicate_header_names"):
        w.append(f"evidence {eid}: repeated column names {', '.join(e['duplicate_header_names'])}; the first is used")
    if not (e.get("requested_start") and e.get("requested_end")):
        w.append(f"evidence {eid}: no requested window recorded, so the report cannot tell which part of the window "
                 f"is missing; add it with 'valkyrie-ir evidence annotate'")
    if not e.get("filter"):
        w.append(f"evidence {eid}: no export filter recorded; if api_key_id is empty, the filter is the only basis "
                 f"for attributing rows to a key ('valkyrie-ir evidence annotate --filter ...')")
    if e.get("writable_at_intake"):
        w.append(f"{e['path']} is writable; make evidence read-only (chmod a-w)")
    return w, notes


def _entry_summary(e: dict) -> dict:
    return {k: e.get(k) for k in ("evidence_id", "path", "role", "records_parsed", "records_rejected", "ts_unparsed",
                                  "ts_implausible", "lines_unaccounted", "stats_rows", "reason")
            if e.get(k) is not None}


def cmd_intake(args) -> int:
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import ingest

    case = _open_for_write(args.case_dir)
    if args.expected_sha256 and len(args.files) != 1:
        raise CaseError("--expected-sha256 applies to a single file; intake files one at a time")
    opts = {
        "source": args.source,
        "requested_start": ingest.parse_utc(args.requested_start, "--requested-start"),
        "requested_end": ingest.parse_utc(args.requested_end, "--requested-end"),
        "collected_utc": ingest.parse_utc(args.collected_utc, "--collected-utc"),
        "filter": args.filter,
        "received_from": args.received_from,
        "note": args.note,
        "assume_tz": args.assume_tz,
        "ts_format": args.ts_format,
        "encoding": args.encoding or "utf-8",
        "encoding_explicit": args.encoding is not None,
        "overrides": _parse_maps(args.map),
        "delimiter": args.delimiter,
        "expected_sha256": args.expected_sha256,
        "max_uncompressed_bytes": int(args.max_uncompressed_gb * 1024 ** 3),
        "accept_unaccounted_lines": args.accept_unaccounted_lines,
        "aggregated_by": args.aggregated_by,
    }
    if opts["requested_start"] and opts["requested_end"] and opts["requested_start"] >= opts["requested_end"]:
        raise CaseError("--requested-start must be before --requested-end")
    ingest.check_options(opts)
    committed: list[dict] = []
    housekeeping: dict = {}

    def commit(entries: list[dict], replaced: bool, protect) -> None:
        """Save the manifest and audit this file's entries before the next file is read."""
        if protect is not None:
            case.protect_dir(protect)
        if replaced:
            by_id = {e["evidence_id"]: e for e in entries}
            case.data["evidence"] = [by_id.get(e["evidence_id"], e) for e in case.evidence]
        else:
            case.evidence.extend(entries)
        case.save()
        result = {"evidence": [_entry_summary(e) for e in entries]}
        if replaced:
            result["retried_members"] = [e["evidence_id"] for e in entries]
        result.update(housekeeping)
        housekeeping.clear()
        _audit(case, "intake", args._argv,
               inputs=[{"path": e["path"], "sha256": e["sha256"]} for e in entries if e.get("sha256")],
               outputs=_outputs(case, [case.manifest_path]), result=result)
        committed.extend(entries)

    with case_lock(case):
        removed_dirs = ingest.remove_extraction_leftovers(case)
        if removed_dirs:
            housekeeping["removed_leftover_extractions"] = removed_dirs
        con = store.connect(case)
        try:
            orphans = store.remove_orphan_rows(con, _parsed_ids(case))
            if orphans:
                housekeeping["removed_orphan_store_rows"] = _orphan_summary(orphans)
            res = ingest.intake(case, con, [Path(f) for f in args.files], opts, commit)
            con.execute("CHECKPOINT")
        except BaseException as exc:
            try:   # rows of the file that failed are not in the manifest: remove them now
                left = store.remove_orphan_rows(con, _parsed_ids(case))
                if left:
                    housekeeping["removed_orphan_store_rows_after_failure"] = _orphan_summary(left)
            except Exception:
                pass
            try:
                _audit(case, "intake (failed)", args._argv,
                       outputs=_outputs(case, [case.manifest_path]),
                       result={"error": f"{type(exc).__name__}: {exc}",
                               "evidence_committed_before_failure": [e["evidence_id"] for e in committed],
                               **housekeeping})
            except Exception as audit_exc:
                _warn(f"the failure could not be recorded in the audit log ({audit_exc})")
            if committed:
                _warn(f"evidence committed before the failure stays in the case and is recorded: "
                      f"{', '.join(str(e['evidence_id']) + ' (' + e['path'] + ')' for e in committed)}. Re-running "
                      f"the same command skips those files.")
            raise
        finally:
            con.close()
        if not committed and (res["skipped"] or housekeeping):
            _audit(case, "intake", args._argv, outputs=_outputs(case, [case.manifest_path]),
                   result={"evidence": [], "skipped": res["skipped"], **housekeeping})
    warnings, notes = [], []
    for s in res["skipped"]:
        notes.append(f"{s['path']} skipped: {s['reason']} (evidence {s['evidence_id']})")
    for e in res["added"]:
        _print(f"Evidence {e['evidence_id']}: {e['path']} [{e.get('role')}]")
        if e.get("sha256"):
            _print(f"  SHA-256 {e['sha256']}  ({e['size_bytes']:,} bytes)  {e['custody']}")
        if e.get("role") == "parsed" and e["source_type"] == "sendgrid-activity-csv":
            _print(f"  {e['records_parsed']:,} records parsed, {e['records_rejected']:,} rejected, "
                   f"{e['ts_unparsed']:,} without a parseable timestamp, {e.get('ts_implausible', 0):,} with an "
                   f"implausible one")
            _print(f"  time span {e['ts_min_utc']} to {e['ts_max_utc']}")
            _print("  columns mapped: " + ", ".join(f"{c}->{f}" for f, c in e["column_map"].items()))
        elif e.get("role") == "parsed":
            _print(f"  {e['stats_rows']:,} statistics values over {e['days']:,} day(s), taken as "
                   f"{e.get('aggregated_by')} buckets ({e.get('aggregated_by_basis')})")
        w, n = _intake_warnings(e, opts)
        warnings += w
        notes += n
    for msg in notes:
        _note(msg)
    for msg in warnings:
        _warn(msg)
    _print(f"Next: intake further slices, then 'valkyrie-ir sendgrid report {case.root}'.")
    _print(_head_line(case))
    return EXIT_ATTENTION if warnings else EXIT_OK


def cmd_annotate(args) -> int:
    from valkyrie_ir.sendgrid.ingest import ACK_KEY, parse_utc

    case = _open_for_write(args.case_dir)
    with case_lock(case):
        e = case.by_id(args.evidence_id)
        if e is None:
            raise CaseError(f"no evidence {args.evidence_id} in this case")
        targets = [e]
        if e.get("role") == "container":   # the window and filter of a zip apply to its members
            targets += case.members_of(e["evidence_id"])
        unparsed = [t for t in targets if t.get("role") in ("member-not-parsed", "member-skipped")]
        if args.acknowledge_not_parsed is not None and not unparsed:
            raise CaseError(f"--acknowledge-not-parsed applies to zip members that were not parsed; evidence "
                            f"{args.evidence_id} is not (and does not contain) one")
        values = [("requested_start", parse_utc(args.requested_start, "--requested-start")),
                  ("requested_end", parse_utc(args.requested_end, "--requested-end")),
                  ("collected_utc", parse_utc(args.collected_utc, "--collected-utc")),
                  ("filter", args.filter), ("received_from", args.received_from), ("note", args.note)]
        stats = [t for t in targets if t.get("role") == "parsed" and t.get("source_type") == "sendgrid-stats-json"]
        if args.aggregated_by and not stats:
            raise CaseError(f"--aggregated-by applies to Stats API evidence; evidence {args.evidence_id} is not "
                            f"(or does not contain) parsed Stats API output")
        changes: dict[int, dict] = {}
        for t in targets:
            vals = list(values)
            if args.aggregated_by and any(t is x for x in stats):
                vals.append(("aggregated_by", args.aggregated_by))
            if args.acknowledge_not_parsed is not None and any(t is x for x in unparsed):
                vals.append((ACK_KEY, bool(args.acknowledge_not_parsed)))
            c = {}
            for key, value in vals:
                if value is not None and value != t.get(key):
                    c[key] = {"old": t.get(key), "new": value}
            start = c.get("requested_start", {}).get("new", t.get("requested_start"))
            end = c.get("requested_end", {}).get("new", t.get("requested_end"))
            if start and end and start >= end:
                raise CaseError(f"the requested start must be before the requested end (evidence {t['evidence_id']})")
            if c:
                changes[t["evidence_id"]] = c
        if not changes:
            _print("Nothing to change.")
            return EXIT_OK
        now = audit.utc_now()
        for t in targets:
            c = changes.get(t["evidence_id"])
            if not c:
                continue
            for key, v in c.items():
                t[key] = v["new"]
                if key == "aggregated_by":
                    t["aggregated_by_basis"] = "evidence annotate"
            note = {"ts_utc": now, "changes": c}
            if t is not e:
                note["via_container"] = e["evidence_id"]
            t.setdefault("annotations", []).append(note)
        case.save()
        _audit(case, "evidence annotate", args._argv, outputs=_outputs(case, [case.manifest_path]),
               result={"evidence_id": args.evidence_id,
                       "changes": {str(k): v for k, v in changes.items()}})
    for eid, c in changes.items():
        for k, v in c.items():
            _print(f"Evidence {eid}: {k}: {v['old']!r} -> {v['new']!r}")
    _print(_head_line(case))
    return EXIT_OK


def cmd_show(args) -> int:
    from valkyrie_ir import store

    case = _open_for_write(args.case_dir)
    if len(args.record_id) < 8:
        raise CaseError("give at least 8 characters of the record_id")
    with case_lock(case):
        con = store.connect(case, read_only=True)
        try:
            rows = con.execute("SELECT evidence_id, ordinal, record_id, CAST(raw AS VARCHAR) FROM sg_event "
                               "WHERE record_id LIKE ? ORDER BY evidence_id, ordinal LIMIT 3",
                               [args.record_id.lower() + "%"]).fetchall()
        finally:
            con.close()
        if not rows:
            raise CaseError(f"no record_id starts with {args.record_id}")
        if len(rows) > 1:
            raise CaseError(f"{args.record_id} matches several records; give more characters")
        eid, ordinal, rid, raw = rows[0]
        _audit(case, "show", args._argv, result={"record_id": rid})
    _warn("the record below is verbatim evidence and may contain personal data")
    _print(json.dumps({"evidence_id": eid, "parsed_record": ordinal, "record_id": rid, "record": json.loads(raw)},
                      indent=2, ensure_ascii=False))
    return EXIT_OK


def cmd_sendgrid_inspect(args) -> int:
    from valkyrie_ir.sendgrid import ingest
    from valkyrie_ir.sendgrid.schema import ALIASES, header_problems, map_columns

    p = Path(args.file)
    if not p.is_file():
        raise CaseError(f"{p} is not a regular file")
    if len(args.delimiter) != 1:
        raise CaseError("--delimiter must be a single character")
    comp = ingest._compression(p)
    if comp == "zip":
        raise CaseError("inspect reads CSV or CSV.gz files; for a zip, list it with 'unzip -l' and intake it "
                        "(members are extracted into the case)")
    header, _ = ingest.read_header(p, comp, args.delimiter, args.encoding)
    problems = header_problems(header)
    if problems:
        raise CaseError(f"the first line does not look like a header: {'; '.join(problems)}")
    try:
        mapping, notes, dups = map_columns(header, _parse_maps(args.map))
    except ValueError as e:
        raise CaseError(str(e)) from None
    _print(f"{p}  ({comp if comp != 'none' else 'uncompressed'}; {len(header)} columns; values are not read)")
    for c in header:
        _print(f"  {c!r:40} {notes[c]}")
    if dups:
        _print(f"Repeated column names: {', '.join(dups)} (the first occurrence is used)")
    missing = [f for f in ALIASES if f not in mapping]
    _print(f"Fields not found: {', '.join(missing) or 'none'}")
    if "ts" not in mapping:
        _print("No timestamp column was recognized; pass --map COLUMN=ts to intake.")
        return EXIT_ATTENTION
    return EXIT_OK


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _evidence_inputs(case: Case) -> list[dict]:
    return [{"path": e["path"], "sha256": e["sha256"]} for e in case.evidence if e.get("sha256")]


def _targeting_store(case: Case):
    """Open the store read-only and build the targeting tables (no recipient addresses leave it here)."""
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import analyze, targeting

    if not any(e.get("role") == "parsed" and e["source_type"] == "sendgrid-activity-csv" for e in case.evidence):
        raise CaseError("the case has no parsed activity export; intake one first")
    if not case.db_path.exists():
        raise CaseError(f"the evidence store {case.db_path} is missing")
    con = store.connect(case, read_only=True)
    try:
        analyze.prepare(case, con)
        avail = analyze.field_availability(case)
        targeting.build(con, avail)
    except BaseException:
        con.close()
        raise
    return con, avail


RECIPIENTS_DELETE = "sendgrid recipients (delete)"


def _recorded_restricted(case: Case) -> dict[str, str]:
    """Every file a 'sendgrid recipients' audit entry recorded (case-relative path -> SHA-256)."""
    key = _key(case)
    out: dict[str, str] = {}
    for e in audit.entries(case.audit_path):
        if e.get("command") == "sendgrid recipients":
            for o in e.get("outputs", []):
                out[key(o["path"])] = o["sha256"]
    return out


def _recipients_delete(case: Case, args) -> int:
    from valkyrie_ir.sendgrid import recipients

    deleted: list[dict] = []
    with case_lock(case):
        try:
            d = recipients.retire(case, args.delete, _recorded_restricted(case), deleted)
        except BaseException as exc:
            if deleted:   # some files are gone: record which, so that verify stops expecting them
                _audit(case, RECIPIENTS_DELETE, args._argv,
                       result={"deleted": deleted, "failed": f"{type(exc).__name__}: {exc}"})
            raise
        _audit(case, RECIPIENTS_DELETE, args._argv, result={"directory": case.rel(d), "deleted": deleted})
    changed = [x["path"] for x in deleted if x["sha256"] and x["sha256"] != x["recorded_sha256"]]
    missing = [x["path"] for x in deleted if x["sha256"] is None]
    _print(f"Deleted {sum(1 for x in deleted if x['sha256']):,} file(s) and the folder {d}. The audit log records "
           f"the deletion with each file's SHA-256; verify no longer expects these files.")
    if changed:
        _warn(f"changed since they were recorded (their current SHA-256 is in the audit log): {', '.join(changed)}")
    if missing:
        _note(f"already missing before this command: {', '.join(missing)}")
    _note("recipient addresses remain in the evidence, in the store (analysis/valkyrie/evidence.duckdb) and in any "
          "copy made of the folder.")
    _print(_head_line(case))
    return EXIT_ATTENTION if changed else EXIT_OK


def cmd_sendgrid_recipients(args) -> int:
    from valkyrie_ir.sendgrid import recipients

    case = _open_for_write(args.case_dir)
    if args.delete:
        return _recipients_delete(case, args)
    with case_lock(case):
        con, avail = _targeting_store(case)
        try:
            paths = recipients.export(case, con, avail, _stamp())
        finally:
            con.close()
        _audit(case, "sendgrid recipients", args._argv, inputs=_evidence_inputs(case), outputs=_outputs(case, paths),
               result={"directory": str(paths[0].parent), "files": [p.name for p in paths]})
    _warn("these files list recipient e-mail addresses (personal data of third parties). Keep them inside the case "
          "and share them only with people who need them.")
    _print(f"Restricted folder (owner-only): {paths[0].parent}")
    for p in paths:
        _print(f"  {p.name}")
    _print(_head_line(case))
    return EXIT_OK


def cmd_sendgrid_enrich_export(args) -> int:
    from valkyrie_ir.sendgrid import enrich, privacy, targeting

    case = _open_for_write(args.case_dir)
    _recipient_column(case, args, "enrichment export")
    with case_lock(case):
        con, avail = _targeting_store(case)
        try:
            targeting.analyze(con, avail, 1)
            paths = enrich.export(case, con, _stamp(), args.domains, args.subjects, audit.head(case.audit_path))
        finally:
            con.close()
        meta = json.loads(paths[-1].read_text(encoding="utf-8"))
        _audit(case, "sendgrid enrich-export", args._argv, inputs=_evidence_inputs(case), outputs=_outputs(case, paths),
               result={"directory": str(paths[0].parent), "rows": meta["rows"], "totals": meta["totals"]})
    d = paths[0].parent
    pv = meta.get("privacy", {})
    off = pv.get("evidence_without_recipient_column") or []
    _print(f"Questions: {d}")
    _print(f"  {meta['rows']['domains']:,} of {meta['totals']['organization_domains']:,} organization domains, "
           f"{meta['rows']['subjects']:,} of {meta['totals']['campaigns']:,} campaigns; "
           + (f"recipient masking was off for evidence {', '.join(map(str, off))}, so they can hold recipient "
              f"addresses and names." if off else "no recipient addresses."))
    flag = f" {privacy.NO_RECIPIENT_COLUMN}" if off else ""
    if pv.get("senders_shown_as_recipient_address"):
        _note(f"{pv['senders_shown_as_recipient_address']:,} campaign sender(s) are also recipient addresses in this "
              f"case and are shown as '<recipient address>@<domain>'; 'valkyrie-ir sendgrid recipients' lists them "
              f"in full (restricted)")
    if pv.get("names_masked_by_the_privacy_gate"):
        _note(_gate_note(pv["names_masked_by_the_privacy_gate"]))
    _print("Next, either:")
    _print(f"  - in Claude Code, run /sendgrid-enrich {d}, then 'valkyrie-ir sendgrid enrich-import {case.root} {d}"
           f"{flag} --enriched-by \"...\"'; or")
    _print(f"  - 'valkyrie-ir sendgrid enrich-run {case.root} {d}{flag} --provider ...' (a model API, Amazon Bedrock, "
           f"Google Vertex AI or a local model).")
    _print(_head_line(case))
    return EXIT_OK


ENRICH_IMPORT = "sendgrid enrich-import"


# What an enrichment command's refusal without --no-recipient-column says: (what did not happen, how the option is
# introduced, what the option then does). The report's refusal is privacy.require_recipient_column's own.
_NO_COLUMN_REFUSAL = {
    "enrichment export": ("the enrichment export was not written",
                          "To write it without recipient masking for that evidence",
                          "every From local part is then shown as {local}, and the export's README.md, its "
                          "export.json and the command's summary line say that masking was off"),
    "run": ("nothing was sent", "To send the questions without recipient masking for that evidence",
            "the transcript, the run's audit log entry and the import of its answers then say that masking was off"),
    "import": ("nothing was imported", "To import the answers without recipient masking for that evidence",
               "the import's import.json and its audit log entry then say that masking was off"),
}


def _recipient_column(case: Case, args, what: str) -> None:
    """Refuse (exit code 3) when an activity export has no recipient column, unless --no-recipient-column."""
    from valkyrie_ir.sendgrid import privacy
    acknowledged = getattr(args, "no_recipient_column", False)
    words = _NO_COLUMN_REFUSAL.get(what)
    if words is None:
        missing = privacy.require_recipient_column(case, acknowledged, what)
    else:
        missing = privacy.missing_recipient_column(case)
        if missing and not acknowledged:
            outcome, how, then = words
            raise CaseError(f"evidence {', '.join(map(str, missing))} has no column mapped to the recipient field "
                            f"'email', so its recipients' addresses and names cannot be masked and the privacy gate "
                            f"cannot look for them; {outcome}. Map the recipient column at intake: 'valkyrie-ir "
                            f"sendgrid inspect FILE' lists the columns; intake the file into a new case with --map "
                            f"COLUMN=email. {how}, give {privacy.NO_RECIPIENT_COLUMN}: "
                            f"{then.format(local=privacy.LOCAL_MASKED)}.")
    if missing:
        _warn(f"recipient masking is off for evidence {', '.join(map(str, missing))} ({privacy.NO_RECIPIENT_COLUMN}): "
              f"its recipients' addresses and names are not masked and the privacy gate cannot look for them"
              + (f"; every From local part is shown as {privacy.LOCAL_MASKED}"
                 if what in ("report", "enrichment export") else ""))


def _gate_note(masked: dict) -> str:
    return (f"privacy gate: {sum(masked.values()):,} recipient name(s) left outside a mask were masked in "
            f"{', '.join(sorted(masked))}")


def _privacy_screen(case: Case):
    """The privacy gate (recipient name set from the store, with the evidence that has no recipient column recorded
    as unchecked, so that llm.run's refusal of a hosted endpoint and its outputs say that masking was off) and a
    screen for question rows about to be sent to a model."""
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import analyze, privacy

    if not case.db_path.exists():
        raise CaseError(f"the evidence store {case.db_path} is missing, so the questions cannot be checked before "
                        f"they are sent")
    con = store.connect(case, read_only=True)
    try:
        names = analyze.names_from_store(con)
    finally:
        con.close()
    names.unchecked = tuple(privacy.missing_recipient_column(case))
    gate = names.gate()

    def screen(kind: str, rows: list[dict]) -> list[dict]:
        rows, n = gate.screen_rows(rows, list(rows[0]) if rows else [], f"{kind}.csv")
        if n:
            _note(f"privacy gate: {n:,} value(s) in {kind}.csv held a recipient name outside a mask; it is masked "
                  f"in what is sent")
        return rows
    return gate, screen


def _changed_since_export(case: Case, export_dir) -> list[int]:
    """Audit entries (sequence numbers) that changed the evidence after an enrichment export was made."""
    from valkyrie_ir.sendgrid import enrich
    try:
        meta = json.loads((enrich.resolve_export(case, export_dir) / "export.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, CaseError):
        return []
    head = (meta.get("audit_head_before_export") or {}).get("seq") or 0
    return [e["seq"] for e in audit.entries(case.audit_path)
            if e.get("command") in ("intake", "case repair") and e.get("seq", 0) > head]


def _imported_answer_files(case: Case) -> dict[tuple[str, str], int]:
    """(case-relative path, SHA-256) of every answer file an enrichment import read -> its import ID."""
    key = _key(case)
    out: dict[tuple[str, str], int] = {}
    for e in audit.entries(case.audit_path):
        res = e.get("result") or {}
        if e.get("command") == ENRICH_IMPORT and "import_id" in res:
            for i in e.get("inputs", []):
                out[(key(i["path"]), i["sha256"])] = res["import_id"]
    return out


def _import(case: Case, args, export_dir, enriched_by: str, only=None) -> dict:
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import enrich

    con = store.connect(case)
    try:
        outs, inputs, summary = enrich.import_answers(case, con, export_dir, enriched_by, _stamp(),
                                                      audit.recorded_outputs(case.audit_path, _key(case)), only=only,
                                                      imported=_imported_answer_files(case))
    finally:
        con.close()
    try:
        _audit(case, ENRICH_IMPORT, args._argv, inputs=inputs, outputs=_outputs(case, outs),
               result={k: v for k, v in summary.items() if k != "inputs"})
    except BaseException:
        # An import the audit log does not record must not stay in the store (verify would report it).
        con = store.connect(case)
        try:
            enrich.remove_import(con, summary["import_id"])
        finally:
            con.close()
        raise
    if summary.get("skipped_already_imported"):
        _note(f"skipped, already imported with the same content: {', '.join(summary['skipped_already_imported'])}")
    if summary.get("values_masked_by_the_privacy_gate"):
        _note(f"privacy gate: {summary['values_masked_by_the_privacy_gate']:,} answer value(s) held an e-mail address "
              f"or a recipient name; they are stored with it replaced by <email> or masked")
    later = _changed_since_export(case, export_dir)
    if later:
        summary["evidence_changed_after_export"] = later
        _warn(f"the evidence changed after this export (audit entries {', '.join(map(str, later))}), so campaign keys "
              f"and organization domains may have changed: answers whose key no longer exists are counted as "
              f"unmatched in the report (§9), not shown. Run 'valkyrie-ir sendgrid enrich-export' again for the "
              f"current questions.")
    _print(f"Imported {summary['domains']:,} domain and {summary['subjects']:,} subject answers from "
           f"{len(inputs):,} file(s) (import {summary['import_id']}); they appear in the next report, labeled "
           f"model-generated and unverified. For a key answered in several imports, the latest import is used.")
    return summary


def cmd_sendgrid_enrich_import(args) -> int:
    case = _open_for_write(args.case_dir)
    _recipient_column(case, args, "import")
    with case_lock(case):
        summary = _import(case, args, args.export_dir, args.enriched_by, only=args.files)
    _print(_head_line(case))
    return EXIT_ATTENTION if summary.get("evidence_changed_after_export") else EXIT_OK


def cmd_sendgrid_enrich_run(args) -> int:
    from valkyrie_ir.sendgrid import enrich, llm

    case = _open_for_write(args.case_dir)
    _recipient_column(case, args, "run")
    kinds = [args.only] if args.only else ["domains", "subjects"]
    written: list[Path] = []
    resolved: dict = {}
    with case_lock(case):
        try:
            key = llm._key(args.provider) if args.provider in llm.PROVIDERS else None
        except CaseError:
            key = None   # llm.run refuses it again, with the reason and without showing it
        gate = None
        try:
            gate, screen = _privacy_screen(case)
            outs, summary, inputs = llm.run(case, args.export_dir, args.provider, args.model, args.base_url,
                                            args.allow_external, kinds, args.batch, _stamp(), args.timeout,
                                            log=_print, recorded_outputs=audit.recorded_outputs(case.audit_path,
                                                                                                _key(case)),
                                            written=written, region=args.region, project=args.project,
                                            resolved=resolved, screen=screen, gate=gate)
        except BaseException as e:
            msg = "interrupted" if isinstance(e, KeyboardInterrupt) else llm.scrub(f"{type(e).__name__}: {e}", key)
            files = [p for p in written if p.exists()]
            if files:   # what was asked and answered before the failure stays recorded
                masking = enrich.masking_summary(gate)
                _audit(case, "sendgrid enrich-run", args._argv, outputs=_outputs(case, files),
                       result={"provider": args.provider, "model": args.model, **resolved, "failed": msg,
                               **({"privacy": masking} if masking else {})})
                _warn(f"the run {'was interrupted' if isinstance(e, KeyboardInterrupt) else 'failed'}; the "
                      f"transcript and any answers received are kept and recorded: "
                      f"{', '.join(str(p) for p in files)}")
                csvs = [p for p in files if p.suffix == ".csv"]
                if csvs:   # not imported: an import after Ctrl-C or an unexpected error could itself be cut short
                    who = (f"{resolved.get('provider', args.provider)} model {resolved.get('model', args.model)} at "
                           f"{resolved.get('endpoint')} via valkyrie-ir enrich-run ("
                           f"{'interrupted' if isinstance(e, KeyboardInterrupt) else 'failed'})"
                           + (f"; {args.enriched_by}" if args.enriched_by else ""))
                    flag = " --no-recipient-column" if getattr(args, "no_recipient_column", False) else ""
                    _note(f"these answers were not imported. To import them: valkyrie-ir sendgrid enrich-import "
                          f"{shlex.quote(str(case.root))} {shlex.quote(str(csvs[0].parent.parent))}{flag} --files "
                          f"{' '.join(shlex.quote(p.name) for p in csvs)} --enriched-by {shlex.quote(who)}")
            # The API key, or a cloud credential llm.run used (scrub knows those without a key).
            if not isinstance(e, KeyboardInterrupt) and llm.scrub(str(e), key) != str(e):
                raise CaseError(llm.scrub(str(e), key)) from None
            raise
        _audit(case, "sendgrid enrich-run", args._argv, inputs=inputs, outputs=_outputs(case, outs), result=summary)
        answered = sum(summary["answered"].values())
        rejected = sum(summary["rejected"].values())
        warnings = list(summary["errors"])
        if rejected:
            warnings.append(f"{rejected:,} answer(s) were rejected after one retry and left unanswered ("
                            f"{', '.join(f'{k} {v:,}' for k, v in summary['rejected'].items() if v)}); the reasons "
                            f"are in the transcript")
        not_sent = {k: summary["rows"][k] - summary["rows_sent"][k] for k in summary["rows"]
                    if summary["rows"][k] > summary["rows_sent"][k]}
        if not_sent:
            warnings.append(f"rows not sent because the run stopped: "
                            f"{', '.join(f'{k} {v:,}' for k, v in not_sent.items())}")
        if not answered:
            warnings.append("the model gave no valid answer, so nothing was imported")
        for w in warnings:
            _warn(w)
        if summary.get("answer_values_masked"):
            _note(f"privacy gate: {summary['answer_values_masked']:,} answer value(s) held an e-mail address or a "
                  f"recipient name; they are written with it replaced by <email> or masked")
        _print(f"Answers: {', '.join(f'{k} {v:,}' for k, v in summary['answered'].items())}; rejected after one "
               f"retry: {', '.join(f'{k} {v:,}' for k, v in summary['rejected'].items())}. Transcript: {outs[-1]}")
        csvs = [p for p in outs if p.suffix == ".csv"]
        if csvs and not args.no_import:
            who = (f"{summary['provider']} model {summary['model']} at {summary['endpoint']} via valkyrie-ir "
                   f"enrich-run" + (f"; {args.enriched_by}" if args.enriched_by else ""))
            if _import(case, args, args.export_dir, who, only=csvs).get("evidence_changed_after_export"):
                warnings.append("the evidence changed after the export (see the warning above)")
        elif csvs:
            flag = " --no-recipient-column" if getattr(args, "no_recipient_column", False) else ""
            _print(f"Not imported (--no-import). To import these answers: valkyrie-ir sendgrid enrich-import "
                   f"{case.root} {csvs[0].parent.parent}{flag} --files {' '.join(p.name for p in csvs)} "
                   f"--enriched-by \"...\"")
    _print(_head_line(case))
    return EXIT_ATTENTION if warnings else EXIT_OK


def cmd_sendgrid_report(args) -> int:
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import analyze, report

    case = _open_for_write(args.case_dir)
    _recipient_column(case, args, "report")
    parsed = [e for e in case.evidence if e.get("role") == "parsed"]
    if parsed and not case.db_path.exists():
        raise CaseError(f"the evidence store {case.db_path} is missing although the manifest lists parsed evidence; "
                        f"create a new case and intake the same files to rebuild it")
    with case_lock(case):
        con = store.connect(case)
        try:
            a = analyze.analyze(case, con, top=args.top)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            head = audit.head(case.audit_path)
            outs = report.write_outputs(case, con, a, stamp, head)
            shared: list = []
            if args.shareable:
                from valkyrie_ir.sendgrid import shareable
                try:
                    shared = shareable.write_outputs(case, con, a, stamp, head, args.no_recipient_column)
                except BaseException:   # nothing is kept unrecorded: the full report goes too
                    shareable.remove_outputs(case, outs, outs[0].parent)
                    raise
        finally:
            con.close()
        _audit(case, "sendgrid report", args._argv,
               inputs=[{"path": e["path"], "sha256": e["sha256"]} for e in case.evidence if e.get("sha256")],
               outputs=_outputs(case, outs + shared),
               result={"records": a["summary"]["totals"]["records"],
                       **({"shareable": [case.rel(p) for p in shared if p.parent == case.reports_dir]}
                          if shared else {})})
    md = [o for o in outs if o.suffix == ".md"][0]
    _print(f"Report: {md}")
    _print(f"JSON:   {md.with_suffix('.json')}")
    _print(f"Tables: {outs[0].parent}")
    if shared:
        smd = [o for o in shared if o.suffix == ".md"][0]
        _print(f"Shareable report: {smd}")
        _print(f"Shareable JSON:   {smd.with_suffix('.json')}")
        _print(f"Shareable tables: {shared[0].parent}")
    for h in a["headline_items"]:
        if h["attention"]:
            _warn(h["text"])
        else:
            print(f"NOTE: {h['text']}", file=sys.stderr, flush=True)
    if a.get("privacy_gate"):
        _note(_gate_note(a["privacy_gate"]))
    if a.get("shareable_privacy_gate"):
        _note("shareable report: " + _gate_note(a["shareable_privacy_gate"]))
    _print(_head_line(case))
    # 1 when section 1 lists anything that needs attention (a coverage problem) or nothing was analyzed
    return EXIT_ATTENTION if a["attention"] or not a["has_activity"] else EXIT_OK


def _verify_store(case: Case, problems: list[str]) -> None:
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import enrich

    parsed = [e for e in case.evidence if e.get("role") == "parsed"]
    if not case.db_path.exists():
        if parsed:
            problems.append(f"store: {case.db_path} is missing although the manifest lists parsed evidence")
        return
    try:
        con = store.connect(case, read_only=True)
    except Exception as e:
        problems.append(f"store: cannot open ({str(e).splitlines()[0]})")
        return
    try:
        counts = dict(con.execute("SELECT evidence_id, count(*) FROM sg_event GROUP BY 1").fetchall())
        rejects = dict(con.execute("SELECT evidence_id, count(DISTINCT line) FROM sg_reject GROUP BY 1").fetchall())
        stats = dict(con.execute("SELECT evidence_id, count(*) FROM sg_stats GROUP BY 1").fetchall())
        for table, rows in store.orphan_rows(con, [e["evidence_id"] for e in parsed]).items():
            for eid, n in sorted(rows.items()):
                problems.append(f"store: {n:,} {table} row(s) for evidence {eid}, which is not parsed evidence in the "
                                f"manifest (left by an interrupted or failed intake; 'valkyrie-ir case repair' "
                                f"removes them)")
        for e in parsed:
            eid = e["evidence_id"]
            if e["source_type"] == "sendgrid-activity-csv":
                if counts.get(eid, 0) != e.get("records_parsed"):
                    problems.append(f"store: evidence {eid} has {counts.get(eid, 0):,} records, manifest says "
                                    f"{e.get('records_parsed')}")
                if rejects.get(eid, 0) != e.get("records_rejected", 0):
                    problems.append(f"store: evidence {eid} has {rejects.get(eid, 0):,} rejected records, manifest "
                                    f"says {e.get('records_rejected', 0)}")
                cmap = e.get("column_map", {})
                keys = _json_key_for(e)
                checks = ["sha256(CAST(raw AS VARCHAR)) <> row_sha256",
                          f"record_id <> sha256('{e['sha256']}:' || CAST(ordinal AS VARCHAR))"]
                for field, col in (("ts_raw", cmap.get("ts")), ("originating_ip", cmap.get("originating_ip")),
                                   ("event", cmap.get("event")), ("email", cmap.get("email")),
                                   ("message_id", cmap.get("message_id"))):
                    if col is None:
                        continue
                    key = keys.get(col, col).replace("'", "''")
                    expr = f"(raw ->> '{key}')"
                    if field in ("event", "email"):
                        expr = f"lower(trim({expr}))"
                    elif field != "ts_raw":
                        expr = f"trim({expr})"
                    checks.append(f"{field} IS DISTINCT FROM {expr}")
                bad = con.execute(f"SELECT {', '.join(f'count(*) FILTER (WHERE {c})' for c in checks)} "
                                  f"FROM sg_event WHERE evidence_id = ?", [eid]).fetchone()
                for c, n in zip(checks, bad):
                    if n:
                        problems.append(f"store: evidence {eid}: {n:,} record(s) fail the check '{c}'")
            elif stats.get(eid, 0) != e.get("stats_rows", 0):
                problems.append(f"store: evidence {eid} has {stats.get(eid, 0):,} statistics values, manifest says "
                                f"{e.get('stats_rows', 0)}")
        # Imported enrichment: the stored answers must be the ones each import recorded and hashed.
        try:
            entries = audit.entries(case.audit_path)
        except audit.AuditError:
            entries = None   # an unreadable log is reported by the chain check; there is nothing to compare with
        if entries is not None:
            imports = {}
            for x in entries:
                res = x.get("result") or {}
                if x.get("command") == ENRICH_IMPORT and isinstance(res.get("import_id"), int):
                    imports[res["import_id"]] = x
            problems += enrich.verify_store(case, con, imports)
    finally:
        con.close()


def _json_key_for(e: dict) -> dict[str, str]:
    """The raw-JSON key of each header column (first occurrence keeps its name)."""
    return {h: h for h in e.get("header", [])}


def _retired_outputs(case: Case, entries: list[dict] | None) -> dict[str, int]:
    """Recorded outputs that a later 'sendgrid recipients --delete' deleted: path -> sequence number of that entry."""
    key = _key(case)
    last_out: dict[str, int] = {}
    deleted: dict[str, int] = {}
    for e in entries or []:
        for o in e.get("outputs", []):
            last_out[key(o["path"])] = e.get("seq", 0)
        if e.get("command") == RECIPIENTS_DELETE:
            for d in (e.get("result") or {}).get("deleted", []):
                deleted[key(d["path"])] = e.get("seq", 0)
    return {p: seq for p, seq in deleted.items() if seq > last_out.get(p, -1)}


def _outside_case(case: Case, p: Path) -> bool:
    """True for a path outside this case that is not in a registered external evidence directory."""
    real = _real(p)
    return not _inside(real, case.root) and not any(_inside(real, d) for d in case.evidence_dirs())


def cmd_verify(args) -> int:
    from valkyrie_ir.sendgrid import ingest

    case = Case.open(args.case_dir)
    problems: list[str] = []
    with case_lock(case):
        ok, n, chain = audit.verify(case.audit_path)
        problems += [f"audit log: {p}" for p in chain]
        _print(f"Audit log: {n} entries, chain {'intact' if ok else 'BROKEN'}")
        try:
            entries = audit.entries(case.audit_path)
        except audit.AuditError:
            entries = None
        if entries == [] and case.evidence:
            problems.append("audit log: empty, but the manifest lists evidence")
        elif entries and entries[0].get("command") != "case init":
            problems.append("audit log: the first entry is not 'case init'; the start of the log is missing")
        if args.expect_head and args.expect_head not in {x.get("hash") for x in entries or []}:
            problems.append(f"audit log: the expected head {args.expect_head} is not in the chain (entries were "
                            f"removed or the log is from another case)")
        if entries:
            _print(f"Audit head: entry {entries[-1]['seq']}, {entries[-1]['hash']}")
        if entries and _recorded_manifest_sha(case) is None:
            problems.append("audit log: no entry records this case's case.json (a log from another case, or a case "
                            "moved or copied after its log recorded absolute paths)")
        key = _key(case)
        recorded_in = audit.recorded_inputs(case.audit_path, key)
        for e in case.evidence:
            if e.get("sha256") and (key(e["path"]), e["sha256"]) not in recorded_in and \
                    e.get("role") != "member-skipped":
                problems.append(f"evidence {e['evidence_id']}: no intake audit entry records {e['path']} with this "
                                f"SHA-256; the manifest entry was not made (or was changed) outside valkyrie-ir")
            if e.get("role") == "member-skipped":
                continue
            src = case.resolve(e.get("extracted_path") or e.get("realpath"))
            if src is None or not os.path.exists(src):
                problems.append(f"evidence {e['evidence_id']}: file missing ({src})")
                continue
            if _outside_case(case, src):
                problems.append(f"evidence {e['evidence_id']}: {src} is outside this case and not in a registered "
                                f"evidence directory; if the case was copied, this checks the original's file")
            sha, _ = sha256_file(Path(src))
            if sha != e["sha256"]:
                problems.append(f"evidence {e['evidence_id']}: SHA-256 is now {sha}, recorded {e['sha256']}")
            _print(f"Evidence {e['evidence_id']}: {'ok' if sha == e['sha256'] else 'MISMATCH'}  {src}")
        _verify_store(case, problems)
        for left in ingest.remove_extraction_leftovers(case, dry_run=True):
            problems.append(f"leftover extraction not referenced by the manifest: {left} (from an interrupted "
                            f"intake; 'valkyrie-ir case repair' removes it)")
        recorded = audit.recorded_outputs(case.audit_path, key)
        recorded_keys = set(recorded)
        retired = _retired_outputs(case, entries)
        for path, sha in recorded.items():
            p = case.resolve(path)
            if path in retired:   # deleted on purpose ('sendgrid recipients --delete'), recorded in the log
                if os.path.lexists(p):
                    problems.append(f"output recorded as deleted (audit entry {retired[path]}) is present again: "
                                    f"{path}")
                continue
            if not os.path.exists(p):
                if not path.endswith(".lock"):
                    problems.append(f"output missing since it was recorded: {path}")
                continue
            if Path(path).is_absolute() and not _inside(_real(p), case.root):
                problems.append(f"recorded output {path} is outside this case (a copied case checks the original's "
                                f"file)")
            if sha256_file(p)[0] != sha:
                problems.append(f"output changed since it was recorded: {path}")
        for d in (case.reports_dir, case.results_dir):
            for p in sorted(d.rglob("*")):
                if p.is_file() and case.rel(p) not in recorded_keys:
                    problems.append(f"file not recorded by any audit entry: {p}")
    for p in problems:
        _print(f"PROBLEM: {p}")
    _print("Verification " + ("passed" if not problems else f"FAILED ({len(problems)} problem(s))"))
    return EXIT_OK if not problems else EXIT_ATTENTION


def _manifest_diff(old: dict, new: dict) -> tuple[list[dict], list[dict], list[str]]:
    """(entries added, entries changed by a zip member retry, other differences) between two manifests."""
    other = []
    for k in sorted(set(old) | set(new)):
        if k in ("evidence", "evidence_dirs"):
            continue
        if old.get(k) != new.get(k):
            other.append(f"top-level field {k!r} differs")
    if not set(old.get("evidence_dirs", [])) <= set(new.get("evidence_dirs", [])):
        other.append("evidence_dirs lost an entry")
    old_ev = {e.get("evidence_id"): e for e in old.get("evidence", [])}
    new_ev = {e.get("evidence_id"): e for e in new.get("evidence", [])}
    top = max([i for i in old_ev if isinstance(i, int)], default=0)
    added, retried = [], []
    for eid, e in old_ev.items():
        n = new_ev.get(eid)
        if n is None:
            other.append(f"evidence {eid} was removed")
        elif n != e:
            if e.get("role") == "member-not-parsed" and len(n.get("retries") or []) > len(e.get("retries") or []):
                retried.append(n)
            else:
                other.append(f"evidence {eid} was changed")
    for eid, e in new_ev.items():
        if eid not in old_ev:
            if isinstance(eid, int) and eid > top:
                added.append(e)
            else:
                other.append(f"evidence {eid} was added out of order")
    return added, retried, other


def cmd_case_repair(args) -> int:
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import ingest

    case = Case.open(args.case_dir)
    with case_lock(case):
        ok, n, chain = audit.verify(case.audit_path)
        if not ok:
            raise CaseError(f"the audit log is damaged ({chain[0]}); repair never changes the audit log. Copy the "
                            f"case aside and inspect it.")
        result: dict = {}
        lines: list[str] = []
        recorded = _recorded_manifest_sha(case)
        if recorded is None and n:
            raise CaseError("the audit log records no case.json for this case, so repair cannot tell which state is "
                            "the last recorded one")
        if recorded and recorded != case.manifest_sha256():
            snap = case.load_snapshot(recorded)
            if snap is None:
                raise CaseError(f"case.json changed since the last command recorded it (SHA-256 {recorded}), and "
                                f"{case.snapshots_dir} holds no intact copy of that version, so repair cannot tell "
                                f"what changed. Restore case.json from a backup, or create a new case.")
            added, retried, other = _manifest_diff(snap, case.data)
            if other:
                raise CaseError("case.json differs from the last recorded version in ways an interrupted intake "
                                "cannot explain (" + "; ".join(other[:10]) + "). The last recorded version is "
                                f"{case.snapshots_dir / (recorded + '.json')}. Review the difference and copy it "
                                f"back by hand if case.json was edited, or create a new case. Nothing was changed.")
            result["manifest_restored_to"] = recorded
            result["entries_not_recorded"] = [_entry_summary(e) for e in added + retried]
            for e in added:
                lines.append(f"Evidence {e['evidence_id']} ({e['path']}, {e.get('role')}) was written to case.json "
                             f"but its intake was never recorded (the intake was interrupted). It is removed from "
                             f"the case; intake {e['path'].split('!')[0]} again.")
            for e in retried:
                lines.append(f"Evidence {e['evidence_id']} ({e['path']}): an interrupted retry is undone; the member "
                             f"is back to 'not parsed'.")
            case.data = snap   # in memory only for a dry run
            if not args.dry_run:
                case.save()
        found = {}
        if case.db_path.exists():
            con = store.connect(case, read_only=args.dry_run)
            try:
                parsed = _parsed_ids(case)
                found = store.orphan_rows(con, parsed) if args.dry_run else store.remove_orphan_rows(con, parsed)
                if not args.dry_run:
                    con.execute("CHECKPOINT")
            finally:
                con.close()
        if found:
            result["removed_orphan_store_rows"] = _orphan_summary(found)
            for table, rows in found.items():
                for eid, cnt in sorted(rows.items()):
                    lines.append(f"Store: {cnt:,} {table} row(s) for evidence {eid}, which is not parsed evidence in "
                                 f"the manifest, are removed (derived data from an interrupted or failed intake).")
        dirs = ingest.remove_extraction_leftovers(case, dry_run=args.dry_run)
        if dirs:
            result["removed_leftover_extractions"] = dirs
            lines += [f"Removed {d}: a zip extraction no manifest entry refers to." for d in dirs]
        if not lines:
            _print("Nothing to repair: case.json matches the audit log, the store holds no rows for evidence "
                   "outside the manifest, and no extraction is left over.")
            return EXIT_OK
        for msg in lines:
            _print(("Would: " if args.dry_run else "") + msg)
        if args.dry_run:
            _print("Dry run: nothing was changed.")
            return EXIT_ATTENTION
        _audit(case, "case repair", args._argv, outputs=_outputs(case, [case.manifest_path]), result=result)
    _print("Repair recorded in the audit log. Evidence files were not touched. Run 'valkyrie-ir verify'.")
    _print(_head_line(case))
    return EXIT_ATTENTION


def cmd_references_check(args) -> int:
    from valkyrie_ir import references
    result = references.run_check(against=args.against or ())
    if args.json:
        print(json.dumps(result.as_json(), indent=2, sort_keys=True))
    else:
        for line in references.format_result(result):
            print(line, file=sys.stderr if line.startswith("error") else sys.stdout)
    if result.errors:
        return EXIT_ERROR
    return EXIT_ATTENTION if args.exit_code and result.drift else EXIT_OK


def cmd_references_list(args) -> int:
    from valkyrie_ir import catalog
    rows = list(catalog.registry().walk())
    for owner, reference in rows:
        print(f"{owner.label}\t{reference.ref}\t{reference.supports}")
    if not rows:
        print("no references are registered: no detection or playbook declares one")
    return EXIT_OK


# ----- parser -----------------------------------------------------------------------------------------------------

ENCODING_CHOICES = ["utf-8", "cp1252", "latin-1", "utf-16"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="valkyrie-ir", formatter_class=argparse.RawDescriptionHelpFormatter,
                                description=DESCRIPTION, epilog=EPILOG)
    p.add_argument("--version", action="version", version=f"valkyrie-ir {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    case = sub.add_parser("case", help="create or repair a case").add_subparsers(dest="case_command", required=True)
    ci = case.add_parser("init", help="create the case layout and manifest")
    ci.add_argument("case_dir", help="directory for the new case (created if missing)")
    ci.add_argument("--case-id", help="case identifier (default: the directory name)")
    ci.add_argument("--evidence-dir", action="append", help="another directory to protect from writes")
    ci.set_defaults(func=cmd_case_init)
    cr = case.add_parser("repair", help="recover a case after an interrupted intake (shows what it changes)")
    cr.add_argument("case_dir")
    cr.add_argument("--dry-run", action="store_true", help="show what would be repaired, change nothing")
    cr.set_defaults(func=cmd_case_repair)

    it = sub.add_parser("intake", help="hash and parse exports into the case")
    it.add_argument("case_dir")
    it.add_argument("files", nargs="+", help="export files: CSV, CSV.gz, zip, or Stats API JSON")
    it.add_argument("--source", required=True, choices=["sendgrid-activity-csv", "sendgrid-stats-json"])
    it.add_argument("--requested-start", help="start of the window the export was asked for (ISO 8601; UTC if no offset)")
    it.add_argument("--requested-end", help="end of the window the export was asked for (ISO 8601)")
    it.add_argument("--filter", help="the exact filter or query used to make the export (e.g. the API key filter)")
    it.add_argument("--received-from", help="who supplied the file (e.g. SendGrid support ticket 12345)")
    it.add_argument("--collected-utc", help="when the file was exported or pulled (ISO 8601)")
    it.add_argument("--note", help="free-text note stored with the evidence entry")
    it.add_argument("--assume-tz", default="UTC", help="time zone for timestamps without an offset (default UTC)")
    it.add_argument("--ts-format", help="strptime format for text timestamps, tried first, e.g. '%%d/%%m/%%Y %%H:%%M' "
                                        "or '%%m/%%d/%%Y %%I:%%M %%p'")
    it.add_argument("--encoding", choices=ENCODING_CHOICES,
                    help="file encoding (default utf-8; a file that is not valid UTF-8 is refused unless this is "
                         "given; cp1252 for files re-saved by Excel on Windows)")
    it.add_argument("--map", action="append", metavar="COLUMN=FIELD",
                    help="map an export column to a field; FIELD '-' leaves the column unmapped (repeatable; "
                         "'sendgrid inspect' lists the fields)")
    it.add_argument("--delimiter", default=",", help="field separator (default ,)")
    it.add_argument("--expected-sha256", help="SHA-256 recorded when the file was collected; intake stops if the "
                                              "file does not match")
    it.add_argument("--max-uncompressed-gb", type=float, default=200.0,
                    help="largest total uncompressed size of a zip, in GB (default 200)")
    it.add_argument("--accept-unaccounted-lines", action="store_true",
                    help="store what parses even when lines are not accounted for or look like swallowed records")
    it.add_argument("--aggregated-by", choices=["day", "week", "month"],
                    help="the Stats API aggregated_by used for a stats file (default: detected from the dates, "
                         "else day)")
    it.set_defaults(func=cmd_intake)

    ev = sub.add_parser("evidence", help="evidence metadata").add_subparsers(dest="ev_command", required=True)
    ea = ev.add_parser("annotate", help="record or correct the window, filter or source of intaken evidence "
                                        "(on a zip container, also its members)")
    ea.add_argument("case_dir")
    ea.add_argument("evidence_id", type=int, help="evidence number, as printed by intake")
    ea.add_argument("--requested-start", help="start of the window the export was asked for (ISO 8601)")
    ea.add_argument("--requested-end", help="end of the window the export was asked for (ISO 8601)")
    ea.add_argument("--filter", help="the exact filter or query used to make the export")
    ea.add_argument("--received-from", help="who supplied the file")
    ea.add_argument("--collected-utc", help="when the file was exported or pulled (ISO 8601)")
    ea.add_argument("--note", help="free-text note stored with the evidence entry")
    ea.add_argument("--aggregated-by", choices=["day", "week", "month"], help="for Stats API evidence")
    ea.add_argument("--acknowledge-not-parsed", action=argparse.BooleanOptionalAction, default=None,
                    help="record that a zip member that was not parsed (for example a README) is not needed, so "
                         "reports list it as information and no longer exit 1 for it; on a zip, for each such "
                         "member. --no-acknowledge-not-parsed withdraws it")
    ea.set_defaults(func=cmd_annotate)

    sh = sub.add_parser("show", help="print one verbatim record by record_id (contains personal data)")
    sh.add_argument("case_dir")
    sh.add_argument("record_id", help="a record_id as shown in the report (at least 8 characters)")
    sh.set_defaults(func=cmd_show)

    sg = sub.add_parser("sendgrid", help="SendGrid analyses").add_subparsers(dest="sg_command", required=True)
    si = sg.add_parser("inspect", help="show how an export's columns map, without reading any values")
    si.add_argument("file", help="a CSV or CSV.gz export")
    si.add_argument("--map", action="append", metavar="COLUMN=FIELD", help="try a column mapping, as for intake")
    si.add_argument("--delimiter", default=",", help="field separator (default ,)")
    si.add_argument("--encoding", default="utf-8", choices=ENCODING_CHOICES, help="file encoding (default utf-8)")
    si.set_defaults(func=cmd_sendgrid_inspect)
    sr = sg.add_parser("report", help="write the triage report (Markdown, JSON and CSV tables)")
    sr.add_argument("case_dir")
    sr.add_argument("--no-recipient-column", action="store_true", help=NO_RECIPIENT_COLUMN_HELP)
    sr.add_argument("--top", type=_positive_int, default=25,
                    help="rows per table in the Markdown and JSON reports (default 25); the CSV tables hold every "
                         "row, except earliest_sends.csv, which holds the first 1,000 sends")
    sr.add_argument("--shareable", action="store_true",
                    help="also write a shareable report for readers outside the response team (reports/"
                         "sendgrid-shareable-<time>.md and .json, and its tables): coverage, totals, timeline, "
                         "originating IPs, sender and link domains, recipient domain types, organization domains "
                         "(fewer than 5 recipients folded), countries, mail hosts, campaigns by ID and key, and "
                         "enrichment labels; never subjects, local parts, display names, reasons, URL paths or "
                         "free-text answers. Like the full report, refused when an activity export has no email "
                         "column unless --no-recipient-column is given; the shareable report then states that "
                         "those recipients are unknown")
    sr.set_defaults(func=cmd_sendgrid_report)
    rc = sg.add_parser("recipients", help="write every recipient address to a restricted folder (personal data), "
                                          "or delete such a folder")
    rc.add_argument("case_dir")
    rcg = rc.add_mutually_exclusive_group(required=True)
    rcg.add_argument("--include-personal-data", action="store_true",
                     help="confirm that recipient e-mail addresses may be written out")
    rcg.add_argument("--delete", metavar="DIR",
                     help="delete a restricted folder this command made (analysis/valkyrie/restricted/"
                          "recipients-<time>) and record the deletion in the audit log; verify then no longer "
                          "expects its files. The addresses stay in the evidence and the store")
    rc.set_defaults(func=cmd_sendgrid_recipients)
    ee = sg.add_parser("enrich-export", help="write enrichment questions: organization domains and campaign subjects "
                                             "(masked as in the report)")
    ee.add_argument("case_dir")
    ee.add_argument("--domains", type=_positive_int, default=500, help="organization domains, largest first (default 500)")
    ee.add_argument("--subjects", type=_positive_int, default=300, help="campaigns, largest first (default 300)")
    ee.add_argument("--no-recipient-column", action="store_true", help=NO_RECIPIENT_COLUMN_HELP)
    ee.set_defaults(func=cmd_sendgrid_enrich_export)
    ei = sg.add_parser("enrich-import", help="validate filled enrichment answers and import them")
    ei.add_argument("case_dir")
    ei.add_argument("export_dir", help="the folder enrich-export wrote")
    ei.add_argument("--enriched-by", required=True, help="who or what filled the answers, and who reviewed them")
    ei.add_argument("--no-recipient-column", action="store_true", help=NO_RECIPIENT_COLUMN_HELP)
    ei.add_argument("--files", nargs="+", metavar="FILE",
                    help="import exactly these answer files from the export's filled/ folder (default: every "
                         "domains*.csv and subjects*.csv there that no earlier import read with the same content)")
    ei.set_defaults(func=cmd_sendgrid_enrich_import)
    er = sg.add_parser("enrich-run", help="fill an enrichment export with a model API or a local model, then import")
    er.add_argument("case_dir")
    er.add_argument("export_dir", help="the folder enrich-export wrote")
    er.add_argument("--provider", required=True,
                    choices=["anthropic", "bedrock", "vertex", "openai", "gemini", "openai-compatible"],
                    help="anthropic: Claude API; bedrock: Claude on Amazon Bedrock; vertex: Claude on Google Vertex "
                         "AI; openai; gemini; openai-compatible: a server such as Ollama")
    er.add_argument("--model", help="model name (default for anthropic: claude-sonnet-5-5; required otherwise: for "
                                    "bedrock a Bedrock model ID or inference profile ID, for vertex a Vertex AI "
                                    "model ID)")
    er.add_argument("--base-url", help="API base URL, e.g. http://localhost:11434/v1 for Ollama; for a hosted "
                                       "provider, a gateway, proxy or private endpoint in place of its default host")
    er.add_argument("--region", help="bedrock: AWS region (default: AWS_REGION, then AWS_DEFAULT_REGION); vertex: "
                                     "Google Cloud region, e.g. global (default: CLOUD_ML_REGION)")
    er.add_argument("--project", help="vertex: Google Cloud project ID (default: GOOGLE_CLOUD_PROJECT, then "
                                      "CLOUDSDK_CORE_PROJECT)")
    er.add_argument("--allow-external", action="store_true",
                    help="confirm that domains and subjects may be sent to a hosted API (they hold no recipient "
                         "addresses unless recipient masking is off: --no-recipient-column)")
    er.add_argument("--batch", type=_positive_int, default=25, help="rows per request (default 25)")
    er.add_argument("--only", choices=["domains", "subjects"], help="fill only the domain or only the subject "
                                                                    "questions")
    er.add_argument("--timeout", type=float, default=180.0,
                    help="seconds allowed for each request as a whole, at most 3600 (default 180)")
    er.add_argument("--no-import", action="store_true",
                    help="write the answers but do not import them ('enrich-import --files' imports them later)")
    er.add_argument("--enriched-by", help="added to the recorded provenance, e.g. the reviewer's name")
    er.add_argument("--no-recipient-column", action="store_true", help=NO_RECIPIENT_COLUMN_HELP)
    er.set_defaults(func=cmd_sendgrid_enrich_run)

    rf = sub.add_parser("references", help="vendor-documentation references of detections and playbooks "
                                           "(needs no case)").add_subparsers(dest="ref_command", required=True)
    rk = rf.add_parser("check", help="verify the vendored reference records, resolve every registered reference, "
                                     "and list each one whose section changed or is gone in a later edition",
                       description="Verifies the vendored reference records against their recorded SHA-256 and "
                                   "schema, resolves every reference a detection or playbook declares, and "
                                   "compares each with every later vendored edition of its pack and with each "
                                   "--against record. Reads no case and opens no network connection.",
                       epilog="exit codes: 0 every reference resolves (changed or gone sections may be listed); "
                              "1 with --exit-code, something changed or is gone; 2 usage error; 3 a reference is "
                              "malformed or does not resolve, a vendored record fails its hash or schema, or an "
                              "--against file is invalid")
    rk.add_argument("--against", action="append", metavar="FILE",
                    help="a later reference record of a pack (a downloaded history record) to compare the "
                         "references with, without vendoring it; repeat for more files")
    rk.add_argument("--json", action="store_true", help="print the result as JSON")
    rk.add_argument("--exit-code", action="store_true",
                    help="exit with 1 when a referenced unit or section changed or is gone")
    rk.set_defaults(func=cmd_references_check)
    rl = rf.add_parser("list", help="print every registered reference with its owner and the claim it supports")
    rl.set_defaults(func=cmd_references_list)

    vf = sub.add_parser("verify", help="re-hash evidence and outputs, check the store against the evidence, check "
                                       "the audit chain")
    vf.add_argument("case_dir")
    vf.add_argument("--expect-head", help="an audit hash recorded elsewhere (for example in a shared report)")
    vf.set_defaults(func=cmd_verify)
    return p


def _first_line(e: BaseException) -> str:
    text = str(e).strip()
    return text.splitlines()[0] if text else type(e).__name__


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args = build_parser().parse_args(argv)
    args._argv = argv
    _SIGNAL[0] = None
    with _signal_handlers():
        try:
            return args.func(args)
        except KeyboardInterrupt as e:
            signum = getattr(e, "signum", None) or _SIGNAL[0]
            print("interrupted" + (f" by signal {signum}" if signum else ""), file=sys.stderr)
            return 128 + signum if signum else EXIT_INTERRUPTED
        except (CaseError, FileNotFoundError, audit.AuditError) as e:
            print(f"error: {e}", file=sys.stderr)
            return EXIT_ERROR
        except (OSError, EOFError, UnicodeError, ValueError) as e:
            print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
            return EXIT_ERROR
        except Exception as e:
            if _SIGNAL[0]:   # a signal arrived while DuckDB was running; DuckDB reports it as its own error
                print(f"interrupted by signal {_SIGNAL[0]}", file=sys.stderr)
                return 128 + _SIGNAL[0]
            if type(e).__module__.startswith(("duckdb", "_duckdb")) and not isinstance(e, MemoryError):
                print(f"error: {_first_line(e)}", file=sys.stderr)
                return EXIT_ERROR
            if os.environ.get("VALKYRIE_DEBUG") == "1":
                traceback.print_exc()
            where = getattr(args, "case_dir", None)
            print(f"error: unexpected {type(e).__name__}: {_first_line(e)[:500]}. This is a bug or an environment "
                  f"problem (for example memory or disk space)."
                  + (f" Run 'valkyrie-ir verify {where}' before continuing." if where else "")
                  + " Set VALKYRIE_DEBUG=1 to print the traceback.", file=sys.stderr)
            return EXIT_UNEXPECTED


if __name__ == "__main__":
    sys.exit(main())
