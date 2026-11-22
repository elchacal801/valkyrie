"""valkyrie-ir command line. Every command except 'sendgrid enrich-run' runs offline; commands that change a case, and
'show', append to its audit log."""

import argparse
import json
import os
import shlex
import shutil
import signal
import sys
import tempfile
import time
import traceback
import unicodedata
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from valkyrie_ir import __version__, audit
from valkyrie_ir import case as _case
from valkyrie_ir.case import Case, CaseError, Interrupted, _inside, _real
from valkyrie_ir.hashing import sha256_file

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

EXIT_OK, EXIT_ATTENTION, EXIT_USAGE, EXIT_ERROR, EXIT_UNEXPECTED, EXIT_INTERRUPTED = 0, 1, 2, 3, 4, 130

DESCRIPTION = """VALKYRIE: offline, evidence-preserving incident response and threat-intelligence analysis on
evidence already collected.

source packs: sendgrid (Email Activity exports in CSV or JSON, Stats API JSON, Email Logs API JSON, Event
Webhook batches and account configuration snapshots); in this development build also ip-intel (IP intelligence
the analyst states) and, with parsers built from Microsoft's schema pages and not yet compared with real exports,
m365-ual (Unified Audit Log), entra-signins and entra-audit (Microsoft Graph sign-in and directory audit lists);
see 'valkyrie-ir intake --help' and 'valkyrie-ir m365 inspect --help'
planned sources by track: https://github.com/elchacal801/valkyrie/blob/master/docs/roadmap.md"""

EPILOG = """workflow (sendgrid source pack):
  1. valkyrie-ir case init CASE_DIR
  2. copy the exports into CASE_DIR/evidence/ and make them read-only (chmod -R a-w CASE_DIR/evidence)
  3. valkyrie-ir sendgrid inspect FILE          (shows how the columns or JSON keys map; shows no values)
  4. valkyrie-ir intake CASE_DIR FILE --source sendgrid-activity-csv \\
         --requested-start ... --requested-end ... --filter "exact export filter"
     (give the window and filter the export was made with; repeat for each export with its own window
     or filter; the other --source values are listed by 'valkyrie-ir intake --help')
     Email Logs responses saved from the API (searches and message details), with NAME.headers.txt,
     NAME.request.json and NAME.request.txt kept next to each NAME.json:
       valkyrie-ir intake CASE_DIR FILE.json --source sendgrid-email-logs --collected-utc ...
     Account configuration responses saved from the API (GET requests only), with NAME.request.txt and
     NAME.headers.txt kept next to each NAME.json, every file of one snapshot with the same label:
       valkyrie-ir intake CASE_DIR FILE.json --source sendgrid-config --snapshot S1 --collected-utc ...
     Event Webhook batches an endpoint saved: the POST bodies as received, with the request headers of
     each body in NAME.headers.txt, or a log of POSTs with their bodies and headers:
       valkyrie-ir intake CASE_DIR FILE.json --source sendgrid-webhook --webhook-id ID \\
           --public-key-file KEY_FILE
  5. valkyrie-ir sendgrid report CASE_DIR       (read section 1 of the report first)
  6. valkyrie-ir verify CASE_DIR                (before sharing anything)
  if an intake was killed or the machine lost power: valkyrie-ir case repair CASE_DIR

exit codes:
  0  done
  1  done, but something needs attention: warnings were printed, verification failed, 'sendgrid report'
     found nothing to analyze, 'sendgrid inspect' found no timestamp column, 'case repair' changed
     the case (with --dry-run: found something to repair), 'references check --exit-code' found a
     referenced unit or section that changed or is gone, or evidence in the case contradicts a
     statement 'm365 declare' recorded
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
_SIGNAL: list = _case.SIGNAL   # the signal that interrupted the running command
# The case locks this process holds (lock file path -> open file): a command takes the lock of its case once, before
# it reads the manifest, and keeps it until it ends.
_HELD: dict = {}
# A multi-file intake writes case.json, and the audit entry that records the files read since the last write, after
# the first file that ends INTAKE_FLUSH_SECONDS or more after the last write, and INTAKE_FLUSH_FACTOR times as long
# as that write took (and when it ends or fails), rather than after every file.
INTAKE_FLUSH_SECONDS = 10.0
INTAKE_FLUSH_FACTOR = 10.0


@contextmanager
def _signal_handlers():
    def handler(signum, frame):
        _SIGNAL[0] = signum
        raise Interrupted(signum)

    old = {}
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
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


def _acquire(case: Case) -> str | None:
    """Take the lock of the case for this process and return its key; None when this process already holds it."""
    lock = case.guard_output(case.logs_dir / ".valkyrie.lock")
    key = str(lock)
    if key in _HELD:
        return None
    f = open(lock, "a+")
    if fcntl is not None:
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            f.close()
            raise CaseError("another valkyrie-ir command is running on this case; wait for it to finish") from None
    _HELD[key] = f
    return key


def _release(key: str | None) -> None:
    f = _HELD.pop(key, None) if key is not None else None
    if f is not None:
        try:
            if fcntl is not None:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        finally:
            f.close()


def _release_all() -> None:
    for key in list(_HELD):
        _release(key)


@contextmanager
def case_lock(case: Case):
    """Hold the lock of the case. Inside a command that already holds it (every command takes it when it opens the
    case, _open_locked) this does nothing, so nested uses do not wait for each other."""
    key = _acquire(case)
    try:
        yield
    finally:
        _release(key)


def _open_locked(case_dir) -> Case:
    """Open a case, take its lock and read case.json again under the lock, so that the command works on the
    manifest as the last command left it and not on one read while another command was still writing. The lock is
    kept until the command ends (main releases it). A case this version does not open is refused before anything is
    created or locked (Case.open)."""
    def state():
        try:
            st = os.stat(_real(case_dir) / "case.json")
        except OSError:
            return None
        return st.st_ino, st.st_size, st.st_mtime_ns

    before = state()
    case = Case.open(case_dir)
    _acquire(case)
    # case.json is replaced as a whole when it is written: the same file as before the lock holds what was read
    return case if before is not None and state() == before else Case.open(case_dir)


def _outputs(case: Case, paths) -> list[dict]:
    """{path, sha256} for each output; paths inside the case are recorded relative to its root."""
    return [{"path": case.rel(p), "sha256": sha256_file(Path(p))[0]} for p in paths]


# Options of one command whose free text can hold an address, masked in its audit entry as privacy.MASKED_OPTIONS are
# in every command's. The --filter and --note of intake and evidence annotate are also masked in case.json
# (privacy.redact, as --part-of is).
MASKED_BY_COMMAND = {"m365 declare": ("--note",),
                     "intake": ("--allow-other-tenant", "--part-of", "--command", "--filter", "--note"),
                     "intake (failed)": ("--allow-other-tenant", "--part-of", "--command", "--filter", "--note"),
                     "evidence annotate": ("--filter", "--note")}


def _audit(case: Case, command: str, argv: list, **kw) -> dict:
    """Append one audit entry. The command line is recorded with the addresses in the values of the options that
    can hold one (a request line, a subuser name: privacy.MASKED_OPTIONS; the options of MASKED_BY_COMMAND for the
    command) replaced with <email>."""
    from valkyrie_ir.sendgrid import privacy
    argv = privacy.mask_argv(argv, MASKED_BY_COMMAND.get(command, ()))
    case.guard_output(case.audit_path)
    snap = None
    if any(o.get("path") == MANIFEST_KEY for o in kw.get("outputs") or []):
        snap = case.snapshot_manifest()   # so that 'case repair' can show and restore this state
    try:
        entry = audit.append(case.audit_path, command, argv, normalize=_key(case), **kw)
    except audit.AuditError as e:
        raise CaseError(str(e)) from None
    if snap is not None and any(o.get("path") == MANIFEST_KEY and o.get("sha256") == snap
                                for o in kw.get("outputs") or []):
        case.prune_snapshots(snap)   # the log now records this version: the earlier copies are not needed
    return entry


def _key(case: Case):
    """Map a recorded path to its key in this case: absolute paths inside the case become case-relative."""
    def norm(p: str) -> str:
        return case.rel(p) if os.path.isabs(p) else p
    return norm


def _recorded_manifest_sha(case: Case) -> str | None:
    return audit.recorded_outputs(case.audit_path, _key(case)).get(MANIFEST_KEY)


def _open_for_write(case_dir) -> Case:
    """Open a case for a command that changes it: the audit log must be intact and case.json unchanged since the
    last command recorded it. The recorded SHA-256 of case.json is the last entry's checkpoint when it has one and
    case.json has that SHA-256; otherwise the whole log is read, and a checkpoint that does not say what the log
    records stops the command."""
    case = _open_locked(case_dir)
    case.guard_output(case.audit_path)
    try:
        # before any work: the command could not record what it changes
        last = audit.check_appendable(case.audit_path)
    except audit.AuditError as e:
        raise CaseError(str(e)) from None
    cp = audit.checkpoint(last)
    if cp is not None and cp[0] is not None and cp[0] == case.manifest_sha256():
        return case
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
    if cp is not None and cp[0] != recorded:
        raise CaseError(f"the last entry of the audit log of {case.root} names case.json {cp[0]} as recorded, but "
                        f"the log records {recorded}: the log was changed outside valkyrie-ir. Nothing was changed. "
                        f"Run 'valkyrie-ir verify'; to continue, create a new case and intake the evidence again.")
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


def _positive_gb(v: str) -> float:
    try:
        n = float(v)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{v!r} is not a number") from None
    if not (n > 0 and n < float("inf")):   # also refuses nan
        raise argparse.ArgumentTypeError("must be a number above 0 (not inf or nan)")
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


def _pack_hooks(source_type: str):
    """The module that prints, warns about and verifies the entries of ``source_type``: a SendGrid pack module
    (sendgrid.sources.pack_for), or the interface module of another pack (valkyrie_ir.registry); None for the source
    types that sendgrid/ingest.py parses itself."""
    from valkyrie_ir import registry
    from valkyrie_ir.sendgrid import sources
    pack = registry.pack_of(source_type)
    if pack is not None and pack.pack_id != "sendgrid":
        return registry.pack_module(pack)
    return sources.pack_for(source_type)


def _intake_warnings(e: dict, opts: dict) -> tuple[list[str], list[str]]:
    """(warnings, notes) for one manifest entry after intake."""
    from valkyrie_ir.sendgrid.ingest import ACK_KEY, not_parsed_advice
    from valkyrie_ir.sendgrid.schema import ACTIVITY_CSV_CAP, shown_name

    w, notes = [], []
    role = e.get("role")
    if role in ("member-not-parsed", "member-skipped", "member-duplicate"):
        msg = f"evidence {e['evidence_id']} ({e['path']}) was not parsed: {e.get('reason')}"
        if e.get(ACK_KEY):
            return w, [msg + " (acknowledged as not needed with 'evidence annotate --acknowledge-not-parsed')"]
        if role == "member-not-parsed":
            msg += ". " + not_parsed_advice(e)
        return [msg], notes
    if role == "recognized":
        return [f"evidence {e['evidence_id']} ({e['path']}) was recognized as {e.get('collector')} output and not "
                f"parsed: {e.get('reason')}. It is hashed and recorded; its records are not counted, so coverage "
                f"from it is not evaluable"], notes
    if role != "parsed":
        return w, notes
    eid = e["evidence_id"]
    pack = _pack_hooks(e["source_type"])
    if pack is not None:
        w, notes = pack.intake_warnings(e)
        w = list(w) + [f"{s['path']} is writable; make evidence read-only (chmod a-w)"
                       for s in [e] + list(e.get("sidecars") or []) if s.get("writable_at_intake")]
        return w, list(notes)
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
        w.append(f"evidence {eid}: {e['records_rejected']:,} record(s) could not be parsed; they are kept in the "
                 f"store and listed in the report by {e.get('reject_line_numbers') or 'line'}")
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
        unmapped = [shown_name(c) for c, note in e.get("column_notes", {}).items() if note.startswith("not mapped")]
        more = (f" (and {e['keys_not_listed']:,} more keys not listed in case.json; 'valkyrie-ir sendgrid inspect "
                f"FILE' lists the keys of the first records)" if e.get("keys_not_listed") else "")
        w.append(f"evidence {eid}: no column for {', '.join(e['key_fields_not_in_export'])}. Unmapped columns: "
                 f"{', '.join(unmapped) or 'none'}{more}. If one of them holds the field, start a new case and intake "
                 f"with --map 'COLUMN=field'.")
    if e.get("duplicate_header_names"):
        w.append(f"evidence {eid}: repeated column names "
                 f"{', '.join(shown_name(d) for d in e['duplicate_header_names'])}; the first is used")
    alts = e.get("column_alternates") or {}
    for field, n in sorted((e.get("alias_conflicts") or {}).items()):
        ks = [(e.get("column_map") or {}).get(field)] + list(alts.get(field) or [])
        w.append(f"evidence {eid}: {n:,} record(s) hold different values (an empty one included) for {field} under "
                 f"the keys {', '.join(shown_name(k) for k in ks if k is not None)}; each record is read from the "
                 f"first of them that it holds, and every value is kept in the raw record")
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
    from valkyrie_ir import intake as intake_driver, registry, store
    from valkyrie_ir.sendgrid import ingest, privacy

    # A source type whose entries need a later reader is refused before the case is opened: this version could not
    # open the case it would write (Case.save refuses such a manifest).
    need = _case.later_reader_for(args.source)
    if need is not None:
        raise CaseError(f"--source {args.source}: a case that holds such evidence needs valkyrie-ir {need} or later "
                        f"to open it, and this is valkyrie-ir {_case.__version__}, which would then not open the case "
                        f"it wrote. Nothing was changed.")
    pack_id = registry.pack_of(args.source).pack_id
    reader = None if pack_id == "sendgrid" else registry.pack_module(registry.pack_of(args.source)).READER
    case = _open_for_write(args.case_dir)
    if args.expected_sha256 and len(args.files) != 1:
        raise CaseError("--expected-sha256 applies to a single file; intake files one at a time")
    opts = {
        "source": args.source,
        "requested_start": ingest.parse_utc(args.requested_start, "--requested-start"),
        "requested_end": ingest.parse_utc(args.requested_end, "--requested-end"),
        "collected_utc": ingest.parse_utc(args.collected_utc, "--collected-utc"),
        # free text the analyst gives: recorded with its addresses masked, as --part-of is (privacy.redact)
        "filter": privacy.redact(args.filter),
        "received_from": args.received_from,
        "note": privacy.redact(args.note),
        "assume_tz": args.assume_tz or "UTC",
        "assume_tz_explicit": args.assume_tz is not None,
        "ts_format": args.ts_format,
        "encoding": args.encoding or "utf-8",
        "encoding_explicit": args.encoding is not None,
        "overrides": _parse_maps(args.map),
        "delimiter": args.delimiter,
        "expected_sha256": args.expected_sha256,
        "max_uncompressed_bytes": int(args.max_uncompressed_gb * 1024 ** 3),
        "accept_unaccounted_lines": args.accept_unaccounted_lines,
        "aggregated_by": args.aggregated_by,
        # pack options (valkyrie_ir.sendgrid.sources.PACK_OPTIONS); a file-valued one as an absolute path
        "records_key": args.records_key,
        "request": args.request,
        "request_body": os.path.abspath(args.request_body) if args.request_body is not None else None,
        "headers": os.path.abspath(args.headers) if args.headers is not None else None,
        "snapshot": args.snapshot,
        "on_behalf_of": args.on_behalf_of,
        "webhook_id": args.webhook_id,
        "public_key_file": os.path.abspath(args.public_key_file) if args.public_key_file is not None else None,
        # Microsoft 365 options (valkyrie_ir.m365.pack.OPTIONS)
        "shape": args.shape,
        "part_of": args.part_of,
        "high_completeness": args.high_completeness,
        "prefer_header": args.prefer_header,
        "allow_other_tenant": args.allow_other_tenant,
        "query_object": os.path.abspath(args.query_object) if args.query_object is not None else None,
        "command": args.command,
        "powershell_session": args.powershell_session,
        "filter_kind": "user" if args.user_filter else None,
        "_files": len(args.files),
    }
    if opts["requested_start"] and opts["requested_end"] and opts["requested_start"] >= opts["requested_end"]:
        raise CaseError("--requested-start must be before --requested-end")
    m365_given = [M365_FLAGS.get(k, f"--{k.replace('_', '-')}") for k in M365_INTAKE_OPTIONS if opts.get(k) is not None]
    if m365_given and pack_id != "m365":
        raise CaseError(f"{', '.join(m365_given)} {'does' if len(m365_given) == 1 else 'do'} not apply to --source "
                        f"{args.source}: {'it reads' if len(m365_given) == 1 else 'they read'} Microsoft 365 "
                        f"evidence only")
    if pack_id == "sendgrid":
        ingest.check_options(opts)
    else:
        reader.check_options(opts)
    committed: list[dict] = []
    housekeeping: dict = {}
    pending: list[tuple[list[dict], bool]] = []
    clock = {"last": time.monotonic(), "cost": 0.0}

    def flush() -> None:
        """Save the manifest and record the files read since the last flush in one audit entry."""
        if not pending:
            return
        t0 = time.monotonic()
        entries = [e for batch, _ in pending for e in batch]
        case.save()
        result = {"evidence": [_entry_summary(e) for e in entries]}
        retried = [e["evidence_id"] for batch, replaced in pending if replaced for e in batch]
        if retried:
            result["retried_members"] = retried
        result.update(housekeeping)
        _audit(case, "intake", args._argv,
               inputs=[{"path": e["path"], "sha256": e["sha256"]} for e in entries if e.get("sha256")]
               + [{"path": x["path"], "sha256": x["sha256"]} for e in entries for x in e.get("sidecars") or []],
               outputs=_outputs(case, [case.manifest_path]), result=result)
        housekeeping.clear()
        pending.clear()
        committed.extend(entries)
        now = time.monotonic()
        clock["last"], clock["cost"] = now, now - t0

    def commit(entries: list[dict], replaced: bool, protect) -> None:
        """Add this file's entries to the manifest in memory (the next file is checked against them) and write
        them out when a flush is due, so that the manifest is not rewritten, hashed and copied once per file."""
        if protect is not None:
            case.protect_dir(protect)
        if replaced:
            by_id = {e["evidence_id"]: e for e in entries}
            case.data["evidence"] = [by_id.get(e["evidence_id"], e) for e in case.evidence]
        else:
            case.evidence.extend(entries)
        pending.append((entries, replaced))
        if time.monotonic() - clock["last"] >= max(INTAKE_FLUSH_SECONDS, INTAKE_FLUSH_FACTOR * clock["cost"]):
            flush()

    with case_lock(case):
        # before anything changes: a case path with glob characters needs a folder of links outside the case
        links = ingest.make_link_dir(case)
        # A store this intake creates and leaves without evidence is removed again: the tables of one pack alone in
        # a new store would make it a store that an earlier reader of a SendGrid-only case cannot open (0.2.0.dev1's
        # verify reads sg_event in every store), while a case without a store reads as one without evidence.
        fresh_store = not case.db_path.exists()
        try:
            removed_dirs = ingest.remove_extraction_leftovers(case)
            if removed_dirs:
                housekeeping["removed_leftover_extractions"] = removed_dirs
            # SQL reads the files named, what intake writes in its working and extraction folders and the folder of
            # links, nothing else
            con = store.connect(case, mode="intake",
                                allowed_paths=[os.path.abspath(f) for f in args.files],
                                allowed_directories=[ingest.work_dir(case), case.extracted_dir]
                                + ([links] if links is not None else []))
            try:
                # The tables of the source type's pack, before anything is read: a store that exists holds them (K4)
                store.ensure_tables(con, args.source)
                orphans = store.remove_orphan_rows(con, _parsed_ids(case))
                if orphans:
                    housekeeping["removed_orphan_store_rows"] = _orphan_summary(orphans)
                recoded = ingest.canonical_categories(con) if pack_id == "sendgrid" else None
                if recoded:
                    housekeeping["categories_rewritten"] = recoded
                files = [Path(f) for f in args.files]
                if pack_id == "sendgrid":
                    res = ingest.intake(case, con, files, dict(opts, _link_dir=links), commit)
                else:
                    res = intake_driver.intake(case, con, files, dict(opts, _link_dir=links), commit, reader)
                flush()
                con.execute("CHECKPOINT")
            except BaseException as exc:
                try:   # the files read before the failure stay in the case
                    flush()
                except Exception as flush_exc:
                    _warn(f"the files read before the failure could not be recorded ({flush_exc})")
                try:   # rows of the file that failed are not in the manifest: remove them now
                    left = store.remove_orphan_rows(con, _parsed_ids(case))
                    if left:
                        housekeeping["removed_orphan_store_rows_after_failure"] = _orphan_summary(left)
                except Exception:
                    pass
                try:
                    _audit(case, "intake (failed)", args._argv,
                           outputs=_outputs(case, [case.manifest_path]),
                           result={"error": privacy.mask_evidence_text(f"{type(exc).__name__}: {exc}"),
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
        finally:
            if links is not None:
                shutil.rmtree(links, ignore_errors=True)
            if fresh_store and pack_id != "sendgrid" and not committed and not _parsed_ids(case):
                _remove_new_store(case)
    warnings, notes = [], []
    from valkyrie_ir.sendgrid import sources
    from valkyrie_ir.sendgrid.schema import shown_name
    for s in res["skipped"]:
        notes.append(f"{s['path']} skipped: {s['reason']}"
                     + (f" (evidence {s['evidence_id']})" if s.get("evidence_id") is not None else ""))
    for e in res["added"]:
        _print(f"Evidence {e['evidence_id']}: {e['path']} [{e.get('role')}]")
        if e.get("sha256"):
            _print(f"  SHA-256 {e['sha256']}  ({e['size_bytes']:,} bytes)  {e['custody']}")
        for x in e.get("sidecars") or []:
            _print(f"  read with it: {x['path']} ({x['role']}), SHA-256 {x['sha256']}")
        pack = _pack_hooks(e.get("source_type") or "")
        if e.get("role") == "parsed" and pack is not None:
            for line in pack.intake_lines(e):
                _print(f"  {line}")
        elif e.get("role") == "parsed" and sources.is_activity_entry(e):
            _print(f"  {e['records_parsed']:,} records parsed, {e['records_rejected']:,} rejected, "
                   f"{e['ts_unparsed']:,} without a parseable timestamp, {e.get('ts_implausible', 0):,} with an "
                   f"implausible one")
            _print(f"  time span {e['ts_min_utc']} to {e['ts_max_utc']}")
            alts = e.get("column_alternates") or {}
            _print("  columns mapped: " + ", ".join(
                "/".join(shown_name(x) for x in [c] + list(alts.get(f) or [])) + f"->{f}"
                for f, c in e["column_map"].items()))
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
    if pack_id == "sendgrid":
        _print(f"Next: intake further slices, then 'valkyrie-ir sendgrid report {case.root}'.")
    _print(_head_line(case))
    return EXIT_ATTENTION if warnings else EXIT_OK


def _remove_new_store(case: Case) -> None:
    """Remove the store file (and its write-ahead log) an intake created and left without evidence (cmd_intake)."""
    for p in (case.db_path, case.db_path.with_name(case.db_path.name + ".wal")):
        try:
            case.guard_output(p).unlink()
        except FileNotFoundError:
            pass


def cmd_annotate(args) -> int:
    from valkyrie_ir.sendgrid import privacy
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
                  ("filter", privacy.redact(args.filter)), ("received_from", args.received_from),
                  ("note", privacy.redact(args.note))]
        stats = [t for t in targets if t.get("role") == "parsed" and t.get("source_type") == "sendgrid-stats-json"]
        if args.aggregated_by and not stats:
            raise CaseError(f"--aggregated-by applies to Stats API evidence; evidence {args.evidence_id} is not "
                            f"(or does not contain) parsed Stats API output")
        from valkyrie_ir import registry

        def windowed(t: dict) -> bool:
            s = registry.source_type(t.get("source_type") or "")
            return bool(s and s.windowed)
        user_filtered = []
        if args.user_filter:   # Q63: under the rules intake applies to --user-filter
            from valkyrie_ir.m365 import pack as m365_pack
            user_filtered = [t for t in targets if t.get("role") == "parsed"]
            problems = [m365_pack.user_filter_problem(t, bool(args.filter)) for t in user_filtered] or [
                m365_pack.user_filter_problem(e)]
            for why in problems:
                if why:
                    raise CaseError(why)
        if (args.requested_start or args.requested_end) and not any(windowed(t) for t in targets):
            raise CaseError(f"--requested-start and --requested-end: the requested window applies to activity "
                            f"exports; evidence {args.evidence_id} is {e.get('source_type')}, which covers no time")
        changes: dict[int, dict] = {}
        span_notes: list[str] = []
        for t in targets:
            vals = [(k, v) for k, v in values
                    if windowed(t) or k not in ("requested_start", "requested_end")]
            if args.aggregated_by and any(t is x for x in stats):
                vals.append(("aggregated_by", args.aggregated_by))
            if args.acknowledge_not_parsed is not None and any(t is x for x in unparsed):
                vals.append((ACK_KEY, bool(args.acknowledge_not_parsed)))
            if any(t is x for x in user_filtered):
                vals += [("filter_kind", "user"), ("filter_kind_basis", "stated_by_analyst")]
            c = {}
            for key, value in vals:
                if value is not None and value != t.get(key):
                    c[key] = {"old": t.get(key), "new": value}
            start = c.get("requested_start", {}).get("new", t.get("requested_start"))
            end = c.get("requested_end", {}).get("new", t.get("requested_end"))
            if start and end and start >= end:
                raise CaseError(f"the requested start must be before the requested end (evidence {t['evidence_id']})")
            if "collected_utc" in c and t.get("role") == "parsed" and t.get("source_type") == "sendgrid-config":
                # what intake refuses is said here in the same words: the files of one snapshot label are one
                # state of the account
                from valkyrie_ir.sendgrid.config import intake as config_intake
                try:
                    config_intake.check_span(case, t["evidence_id"], t.get("snapshot"), t.get("view"),
                                             c["collected_utc"]["new"], f"evidence {t['evidence_id']}")
                except CaseError as far:
                    span_notes.append(str(far).removesuffix(config_intake.NOTHING)
                                      + ". The collection time is recorded as given.")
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
    for msg in span_notes:
        _note(msg)
    _print(_head_line(case))
    return EXIT_OK


def cmd_show(args) -> int:
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import sources

    case = _open_for_write(args.case_dir)
    if len(args.record_id) < 8:
        raise CaseError("give at least 8 characters of the record_id")
    with case_lock(case):
        con = store.connect(case, mode="query")
        try:
            have = store.existing_tables(con)
            from valkyrie_ir import registry
            others = [t for p in registry.PACKS if p.pack_id != "sendgrid"
                      for t in getattr(registry.pack_module(p), "RECORD_TABLES", ())]
            tables = [t for t in [("sg_event", "raw")] + [t for p in sources.packs() for t in p.RECORD_TABLES] + others
                      if t[0] in have]
            if not tables:
                raise CaseError(f"no record_id starts with {args.record_id}")
            rows = con.execute(" UNION ALL ".join(
                f"SELECT evidence_id, ordinal, record_id, CAST({raw} AS VARCHAR), '{table}' FROM {table} "
                f"WHERE record_id LIKE ?" for table, raw in tables) + " ORDER BY 1, 2 LIMIT 3",
                [args.record_id.lower() + "%"] * len(tables)).fetchall()
        finally:
            con.close()
        if not rows:
            raise CaseError(f"no record_id starts with {args.record_id}")
        if len(rows) > 1:
            raise CaseError(f"{args.record_id} matches several records; give more characters")
        eid, ordinal, rid, raw, table = rows[0]
        _audit(case, "show", args._argv, result={"record_id": rid})
        entry = case.by_id(eid) or {}
    text, escaped = _terminal_safe(raw)
    if table == "sg_event" and entry.get("source_type") == "sendgrid-activity-csv":
        what = ("the CSV row as stored at intake: a JSON object of each column name (a repeated name with _2, _3 ...) "
                "and the cell's text as read, not the line as written in the file")
    else:
        what = ("the record as stored at intake, in canonical JSON (keys sorted, no white space, strings re-escaped), "
                "not its text as written in the file")
    _warn(f"'record' below is {what}"
          + (f"; {escaped:,} control or format character(s) in it are shown as JSON \\u escapes" if escaped else "")
          + ". The evidence file itself is unchanged (its SHA-256 is in the manifest). It may contain personal data.")
    # The stored text as it is (not decoded and written again), inside the envelope.
    head = json.dumps({"evidence_id": eid, "parsed_record": ordinal, "record_id": rid}, indent=2)
    _print(head[:-2] + ',\n  "record": ' + text + "\n}")
    return EXIT_OK


_SHOW_ESCAPED = ("Cc", "Cf", "Zl", "Zp")


def _terminal_safe(text: str) -> tuple[str, int]:
    """``text`` (JSON) with every control, format and line or paragraph separator character other than tab, line feed
    and carriage return written as a JSON \\u escape, which reads as the same character, so that a terminal does not
    act on it; and the number of characters escaped. Such a character can only be inside a JSON string."""
    out, n = [], 0
    for ch in text:
        if ch not in "\t\n\r" and unicodedata.category(ch) in _SHOW_ESCAPED:
            b = ch.encode("utf-16-be")
            out.append("".join(f"\\u{int.from_bytes(b[i:i + 2], 'big'):04x}" for i in range(0, len(b), 2)))
            n += 1
        else:
            out.append(ch)
    return "".join(out), n


def cmd_sendgrid_inspect(args) -> int:
    from valkyrie_ir.sendgrid import ingest
    from valkyrie_ir.sendgrid.schema import ALIASES, header_problems, map_columns, shown_name

    p = Path(args.file)
    if not p.is_file():
        raise CaseError(f"{p} is not a regular file")
    if len(args.delimiter) != 1:
        raise CaseError("--delimiter must be a single character")
    comp = ingest._compression(p)
    if comp == "zip":
        raise CaseError("inspect reads CSV or JSON files (plain or .gz); for a zip, list it with 'unzip -l' and "
                        "intake it (members are extracted into the case)")
    if args.encoding != "utf-16" and ingest._head_bytes(p, comp, 2, p) in (b"\xff\xfe", b"\xfe\xff"):
        # Before the file is taken for a CSV or JSON export: its first character cannot be read as UTF-8.
        raise CaseError(f"{p}: the file starts with a UTF-16 byte order mark; inspect it with --encoding utf-16 "
                        f"(and give the same option to intake)")
    # JSON is told by the first character after any amount of white space, as intake tells it.
    try:
        lead = ingest.first_character(p, comp, None, "utf-16" if args.encoding == "utf-16" else "utf-8")
    except ingest.NotUtf16 as e:
        raise CaseError(f"{p}: {e}") from None
    if lead in ("[", "{"):
        from valkyrie_ir.sendgrid import activity_json
        lines, code, stopped = activity_json.inspect(p, _parse_maps(args.map), args.records_key, args.encoding)
        for line in lines:
            _print(line)
        if stopped:
            print(f"error: {stopped}", file=sys.stderr)
        return code
    if args.records_key is not None:
        raise CaseError("--records-key names the key of the object that holds the records in a JSON file; this file "
                        "is not JSON")
    header, _ = ingest.read_header(p, comp, args.delimiter, args.encoding)
    problems = header_problems(header)
    if problems:
        raise CaseError(f"the first line does not look like a header: {'; '.join(problems)}")
    try:
        mapping, notes, dups = map_columns(header, _parse_maps(args.map))
    except ValueError as e:
        raise CaseError(f"{e}; the columns are {ingest._header_shown(header)}") from None
    _print(f"{p}  ({comp if comp != 'none' else 'uncompressed'}; {len(header)} columns; values are not read)")
    for c in header:
        _print(f"  {c!r:40} {notes[c]}")
    if dups:
        _print(f"Repeated column names: {', '.join(shown_name(d) for d in dups)} (the first occurrence is used)")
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


def _targeting_store(case: Case, packs_only_ok: bool = False):
    """Open the store read-only and build the targeting tables (no recipient addresses leave it here). The case
    needs evidence whose records are analyzed as activity (an activity export, or pack evidence that joins them);
    with ``packs_only_ok``, evidence of any pack is enough, and the targeting tables are built only when there are
    such records."""
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import analyze, sources, targeting

    events = any(sources.is_event_entry(e) for e in case.evidence)
    packed = any(e.get("role") == "parsed" and sources.pack_for(e.get("source_type") or "") is not None
                 for e in case.evidence)
    if not events and not (packs_only_ok and packed):
        raise CaseError("the case has no parsed activity export; intake one first")
    if not case.db_path.exists():
        raise CaseError(f"the evidence store {case.db_path} is missing")
    con = store.connect(case, mode="query")
    try:
        analyze.prepare(case, con)
        avail = analyze.field_availability(case)
        if events:
            targeting.build(con, avail)
    except BaseException:
        con.close()
        raise
    return con, avail


RECIPIENTS_DELETE = "sendgrid recipients (delete)"
M365_RESTRICTED_DELETE = "m365 restricted (delete)"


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
    _note("the data the folder held remains in the evidence, in the store (analysis/valkyrie/evidence.duckdb) and in "
          "any copy made of the folder.")
    _print(_head_line(case))
    return EXIT_ATTENTION if changed else EXIT_OK


def cmd_sendgrid_recipients(args) -> int:
    from valkyrie_ir.sendgrid import recipients

    case = _open_for_write(args.case_dir)
    if args.delete:
        return _recipients_delete(case, args)
    with case_lock(case):
        # the restricted files are written from Python (recipients.write_query_csv); the connection writes no file
        con, avail = _targeting_store(case, packs_only_ok=True)
        try:
            paths = recipients.export(case, con, avail, _stamp())
        finally:
            con.close()
        _audit(case, "sendgrid recipients", args._argv, inputs=_evidence_inputs(case), outputs=_outputs(case, paths),
               result={"directory": str(paths[0].parent), "files": [p.name for p in paths]})
    _warn(recipients.restricted_notice([p.name for p in paths]) + " Keep them inside the case and share them only "
          "with people who need them.")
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
    con = store.connect(case, mode="query")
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

    con = store.connect(case, mode="write-derived")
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
        con = store.connect(case, mode="write-derived")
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


def _report_store(case: Case):
    """The store connection the report reads. A case with no SendGrid intake has no store, or a store without the
    SendGrid tables (K4): the report then reads empty SendGrid tables in memory, and no file is created. A store
    without them under parsed SendGrid evidence is refused, not read as empty."""
    from valkyrie_ir import registry, store
    if case.db_path.exists():
        con = store.connect(case, mode="query")
        if store.has_table(con, "sg_event"):
            return con
        con.close()
    def sendgrid(e: dict) -> bool:
        pack = registry.pack_of(e.get("source_type") or "")
        return pack is not None and pack.pack_id == "sendgrid"
    parsed = [e["evidence_id"] for e in case.evidence if e.get("role") == "parsed" and sendgrid(e)]
    if parsed:
        raise CaseError(f"the evidence store {case.db_path} has no SendGrid tables although the manifest lists parsed "
                        f"SendGrid evidence ({', '.join(map(str, parsed))}); create a new case and intake the same "
                        f"files to rebuild it")
    return store.connect_memory(case)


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
        con = _report_store(case)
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
    """Check the store against the manifest and the evidence files. ``case.intact_evidence`` (set by 'verify'): the
    evidence ids whose file has the recorded SHA-256; the rows of the others are not compared with their file (the
    changed or missing file is reported on its own)."""
    from valkyrie_ir import store
    from valkyrie_ir.sendgrid import enrich, ingest, sources
    from valkyrie_ir.sendgrid.analyze import rejected_records

    parsed = [e for e in case.evidence if e.get("role") == "parsed"]
    intact = getattr(case, "intact_evidence", None)
    if intact is None:
        intact = {e["evidence_id"] for e in parsed}
    if not case.db_path.exists():
        if parsed:
            problems.append(f"store: {case.db_path} is missing although the manifest lists parsed evidence")
        return
    # SQL reads again the activity CSV exports whose file is intact, and writes UTF-8 copies of those in another
    # encoding into a temporary folder of its own outside the case
    reread = [e for e in parsed if e["evidence_id"] in intact and e.get("source_type") == "sendgrid-activity-csv"]
    files = [p for p in (case.resolve(e.get("extracted_path") or e.get("realpath")) for e in reread) if p]
    tmp = Path(tempfile.mkdtemp(prefix="valkyrie-verify-"))
    try:
        con = store.connect(case, mode="query", allowed_paths=files, allowed_directories=[tmp])
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        problems.append(f"store: cannot open ({str(e).splitlines()[0]})")
        return
    case.verify_tmp = tmp
    try:
        have = store.existing_tables(con)   # a store without the tables of a pack holds none of its rows (K4)

        def grouped(sql: str, table: str) -> list:
            return con.execute(sql).fetchall() if table in have else []
        counts = dict(grouped("SELECT evidence_id, count(*) FROM sg_event GROUP BY 1", "sg_event"))
        rejects = {r[0]: r[1:] for r in grouped("SELECT evidence_id, count(DISTINCT line), count(*) FROM sg_reject "
                                                "GROUP BY 1", "sg_reject")}
        stats = dict(grouped("SELECT evidence_id, count(*) FROM sg_stats GROUP BY 1", "sg_stats"))
        for table, rows in store.orphan_rows(con, [e["evidence_id"] for e in parsed]).items():
            for eid, n in sorted(rows.items()):
                problems.append(f"store: {n:,} {table} row(s) for evidence {eid}, which is not parsed evidence in the "
                                f"manifest (left by an interrupted or failed intake; 'valkyrie-ir case repair' "
                                f"removes them)")
        problems += [f"store: {x} (rebuild: create a new case and intake the same files)"
                     for x in store.misplaced_problems(con, parsed)]
        from valkyrie_ir import registry
        for e in parsed:
            eid = e["evidence_id"]
            missing = [t for t in registry.tables_written(e["source_type"]) if t not in have]
            if missing:
                problems.append(f"store: evidence {eid} ({e['source_type']}) is parsed, but the store has no "
                                f"{', '.join(missing)} table (rebuild: create a new case and intake the same files)")
                continue
            pack = _pack_hooks(e["source_type"])
            if pack is not None:
                problems += [f"store: {x}" for x in pack.verify_store(con, case, e)]
                continue
            if sources.is_activity_entry(e):
                if counts.get(eid, 0) != e.get("records_parsed"):
                    problems.append(f"store: evidence {eid} has {counts.get(eid, 0):,} records, manifest says "
                                    f"{e.get('records_parsed')}")
                nrej = rejected_records(e, *rejects.get(eid, (0, 0)))
                if nrej != e.get("records_rejected", 0):
                    problems.append(f"store: evidence {eid} has {nrej:,} rejected records, manifest "
                                    f"says {e.get('records_rejected', 0)}")
                problems += [f"store: {x}" for x in ingest.verify_event_rows(con, e)]
                if eid in intact:   # the file is the one intake read: its records are read again and compared
                    problems += [f"store: {x}" for x in ingest.verify_file_rows(con, case, e)]
            elif eid in intact:
                problems += [f"store: {x}" for x in ingest.verify_stats_rows(con, case, e)]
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
        case.verify_tmp = None
        shutil.rmtree(tmp, ignore_errors=True)


def _retired_outputs(case: Case, entries: list[dict] | None) -> dict[str, int]:
    """Recorded outputs that a later 'sendgrid recipients --delete' or 'm365 restricted --delete' deleted: path ->
    sequence number of that entry."""
    key = _key(case)
    last_out: dict[str, int] = {}
    deleted: dict[str, int] = {}
    for e in entries or []:
        for o in e.get("outputs", []):
            last_out[key(o["path"])] = e.get("seq", 0)
        if e.get("command") in (RECIPIENTS_DELETE, M365_RESTRICTED_DELETE):
            for d in (e.get("result") or {}).get("deleted", []):
                deleted[key(d["path"])] = e.get("seq", 0)
    return {p: seq for p, seq in deleted.items() if seq > last_out.get(p, -1)}


def _outside_case(case: Case, p: Path) -> bool:
    """True for a path outside this case that is not in a registered external evidence directory."""
    real = _real(p)
    return not _inside(real, case.root) and not any(_inside(real, d) for d in case.evidence_dirs())


def cmd_verify(args) -> int:
    from valkyrie_ir.sendgrid import ingest, privacy

    case = _open_locked(args.case_dir)
    problems: list[str] = []
    with case_lock(case):
        ok, n, chain = audit.verify(case.audit_path)
        problems += [f"audit log: {p}" for p in chain]
        _print(f"Audit log: {n} entries, chain {'intact' if ok else 'BROKEN'}")
        try:   # the lines that are entries; the chain check above reports the others
            entries = audit.entries(case.audit_path, skip_invalid=True) if case.audit_path.is_file() else None
        except (OSError, audit.AuditError):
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
        problems += [f"audit log: {p}" for p in audit.checkpoint_problems(case.audit_path, _key(case))]
        if entries and _recorded_manifest_sha(case) is None:
            problems.append("audit log: no entry records this case's case.json (a log from another case, or a case "
                            "moved or copied after its log recorded absolute paths)")
        key = _key(case)
        intact: set[int] = set()   # evidence whose file has the recorded SHA-256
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
            sha, why = _file_sha256(src)
            if why:
                problems.append(f"evidence {e['evidence_id']}: {src} {why}, so its SHA-256 cannot be checked")
            elif sha != e["sha256"]:
                problems.append(f"evidence {e['evidence_id']}: SHA-256 is now {sha}, recorded {e['sha256']}")
            else:
                intact.add(e["evidence_id"])
            _print(f"Evidence {e['evidence_id']}: {_hash_state(sha, why, e['sha256'])}  {src}")
            for x in e.get("sidecars") or []:
                sp = case.resolve(x.get("realpath") or x.get("path"))
                if (key(x["path"]), x["sha256"]) not in recorded_in:
                    problems.append(f"evidence {e['evidence_id']}: no intake audit entry records {x['path']} (read "
                                    f"with it as its {x['role']}) with this SHA-256")
                if sp is None or not os.path.exists(sp):
                    problems.append(f"evidence {e['evidence_id']}: {x['role']} file missing ({sp})")
                    continue
                xs, why = _file_sha256(sp)
                if why:
                    problems.append(f"evidence {e['evidence_id']}: {x['role']} file {sp} {why}, so its SHA-256 "
                                    f"cannot be checked")
                elif xs != x["sha256"]:
                    problems.append(f"evidence {e['evidence_id']}: {x['role']} file {x['path']} SHA-256 is now {xs}, "
                                    f"recorded {x['sha256']}")
                _print(f"Evidence {e['evidence_id']} {x['role']}: {_hash_state(xs, why, x['sha256'])}  {sp}")
        # Every file a recorded intake read is listed in the manifest. One that is not means case.json was replaced
        # by an earlier state after that intake was recorded.
        held = {(key(e["path"]), e.get("sha256")) for e in case.evidence}
        held |= {(key(x["path"]), x["sha256"]) for e in case.evidence for x in e.get("sidecars") or []}
        for x in entries or []:
            lost = [i["path"] for i in x.get("inputs", []) if (key(i["path"]), i["sha256"]) not in held] \
                if x.get("command") == "intake" else []
            if lost:
                problems.append(f"audit log: entry {x['seq']} records the intake of {len(lost):,} file(s) that the "
                                f"manifest does not list with that SHA-256 (the first: "
                                f"{privacy.mask_evidence_text(lost[0], limit=200)}). case.json was replaced by an "
                                f"earlier state after that intake (two commands that changed the case at the same "
                                f"time, or a copy put back); create a new case and intake the evidence again")
        case.intact_evidence = intact
        _verify_store(case, problems)
        for left in ingest.remove_extraction_leftovers(case, dry_run=True):
            problems.append(f"leftover extraction not referenced by the manifest: {left} (from an interrupted "
                            f"intake; 'valkyrie-ir case repair' removes it)")
        recorded = audit.recorded_outputs(case.audit_path, key)
        recorded_keys = set(recorded)
        retired = _retired_outputs(case, entries)
        for path, sha in recorded.items():
            p = case.resolve(path)
            if path in retired:   # deleted on purpose (sendgrid recipients or m365 restricted --delete), recorded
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
            now, why = _file_sha256(p)
            if why:
                problems.append(f"recorded output {path} {why}")
            elif now != sha:
                problems.append(f"output changed since it was recorded: {path}")
        for d in (case.reports_dir, case.results_dir):
            for p in sorted(d.rglob("*")):
                if p.is_file() and case.rel(p) not in recorded_keys:
                    problems.append(f"file not recorded by any audit entry: {p}")
        problems += _pseudonym_key_problems(case)
    for p in problems:
        _print(f"PROBLEM: {p}")
    _print("Verification " + ("passed" if not problems else f"FAILED ({len(problems)} problem(s))"))
    return EXIT_OK if not problems else EXIT_ATTENTION


def _pseudonym_key_problems(case) -> list[str]:
    """The pseudonym key against the key_id the audit log recorded for it (valkyrie_ir.pseudonyms): a key replaced,
    removed or unreadable since pseudonyms were written with it."""
    from valkyrie_ir import pseudonyms
    ids = []
    for e in audit.entries(case.audit_path, skip_invalid=True):
        r = e.get("result") if isinstance(e, dict) else None
        k = r.get("pseudonym_key") if isinstance(r, dict) else None
        if isinstance(k, dict) and isinstance(k.get("key_id"), str):
            ids.append((e.get("seq"), k["key_id"]))
    try:
        key = pseudonyms.load(case)
    except (OSError, pseudonyms.PseudonymError) as e:
        return [f"pseudonym key: {e}"]
    rel = case.rel(pseudonyms.key_path(case))
    if key is None:
        return [f"pseudonym key {rel} recorded by audit entry {ids[0][0]} is missing: the pseudonyms written with it "
                f"cannot be made again"] if ids else []
    if not ids:   # made by a command that then wrote nothing: no pseudonym rests on it yet
        return []
    now = pseudonyms.key_id(key)
    bad = [seq for seq, i in ids if i != now]
    return [f"pseudonym key {rel} is not the key audit entry {bad[0]} recorded (its key_id differs): it was replaced "
            f"after pseudonyms were written"] if bad else []


def _file_sha256(path) -> tuple[str | None, str | None]:
    """(SHA-256, None) of the regular file at ``path``; (None, why) when the path is now a directory or another kind
    of file, or cannot be read, so that verify reports it and goes on with the other checks."""
    p = Path(path)
    try:
        if p.is_dir():
            return None, "is now a directory, not a file"
        if not p.is_file():
            return None, "is not a regular file"
        return sha256_file(p)[0], None
    except OSError as e:
        return None, f"cannot be read ({type(e).__name__}: {e.strerror or e})"


def _hash_state(sha: str | None, why: str | None, recorded: str) -> str:
    return "NOT CHECKED" if why else "ok" if sha == recorded else "MISMATCH"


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

    case = _open_locked(args.case_dir)
    with case_lock(case):
        ok, n, chain = audit.verify(case.audit_path)
        if not ok:
            raise CaseError(f"the audit log is damaged ({chain[0]}); repair never changes the audit log. Copy the "
                            f"case aside and inspect it.")
        try:   # an empty log records no state to restore, and the repair could not be recorded
            audit.check_appendable(case.audit_path)
        except audit.AuditError as e:
            raise CaseError(str(e)) from None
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
            dirs_added = sorted(set(case.data.get("evidence_dirs") or []) - set(snap.get("evidence_dirs") or []))
            result["manifest_restored_to"] = recorded
            result["entries_not_recorded"] = [_entry_summary(e) for e in added + retried]
            if dirs_added:
                result["evidence_dirs_not_recorded"] = dirs_added
            for e in added:
                lines.append(f"Evidence {e['evidence_id']} ({e['path']}, {e.get('role')}) was written to case.json "
                             f"but its intake was never recorded (the intake was interrupted). It is removed from "
                             f"the case; intake {e['path'].split('!')[0]} again.")
            for e in retried:
                lines.append(f"Evidence {e['evidence_id']} ({e['path']}): an interrupted retry is undone; the member "
                             f"is back to 'not parsed'.")
            for d in dirs_added:
                lines.append(f"case.json lists the evidence directory {d}, which the last recorded version does not "
                             f"(the intake that added it was interrupted before it was recorded). It is removed "
                             f"from the list; the next intake of a file there adds it again.")
            if not (added or retried or dirs_added):
                lines.append("case.json is not the file the last command recorded, although it lists the same "
                             "evidence (its text differs, for example in white space or the order of its keys). The "
                             "recorded version is restored.")
            case.data = snap   # in memory only for a dry run
            if not args.dry_run:
                case.save()
        found = {}
        if case.db_path.exists():
            con = store.connect(case, mode="query" if args.dry_run else "intake")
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


def cmd_m365_declare(args) -> int:
    """Record the analyst's statements in case.json ``declarations`` (valkyrie_ir.declarations)."""
    from valkyrie_ir import declarations as dl

    given = {k: getattr(args, k) for k in dl.KEYS if getattr(args, k) is not None}
    if not given and args.note is None:
        print("error: m365 declare: give at least one statement (" + ", ".join(o for o, _ in dl.KEYS.values())
              + ") or --note. Nothing was changed.", file=sys.stderr)
        return EXIT_USAGE
    try:
        statements = {k: dl.check(k, v) for k, v in given.items()}
        note = dl.check_note(args.note) if args.note is not None else None
    except dl.DeclarationError as e:
        raise CaseError(f"{e}. Nothing was changed.") from None
    case = _open_for_write(args.case_dir)
    with case_lock(case):
        before = dl.current(case.data)
        after = {**before, **{k: {"value": v} for k, v in statements.items()}}
        s, e = after.get("incident_start", {}).get("value"), after.get("remediated_utc", {}).get("value")
        if s and e and not s < e:
            raise CaseError(f"the incident start ({s}) must be before the remediation time ({e}), as declared or "
                            f"stated now. Nothing was changed.")
        now = audit.utc_now()
        dl.record(case.data, statements, note, now)
        n = len(dl.history(case.data))
        current = dl.current(case.data)
        found = dl.facts(case)
        conflicts = dl.conflicts(current, found)
        case.save()
        _audit(case, "m365 declare", args._argv, outputs=_outputs(case, [case.manifest_path]),
               result={"declaration": n, "statements": statements, "note": note is not None,
                       "conflicts": [{"key": c.key, "stated": c.stated, "source": c.fact.source,
                                      "evidence_ids": list(c.fact.evidence_ids)} for c in conflicts]})
    _print(f"Declaration {n}, {now}: {dl.BASIS}.")
    for k, v in statements.items():
        option, what = dl.KEYS[k]
        old = before.get(k)
        was = f" (replaces {old['value']!r} of declaration {old['declaration']}, which stays recorded)" \
            if old and old["value"] != v else ""
        _print(f"  {option} {v!r}: {what}{was}")
    if note is not None:
        _print(f"  --note {note!r}")
    compared = {f.key for f in found}
    contradicted = {c.key for c in conflicts}
    for k in statements:
        if k not in compared:
            _note(f"{dl.KEYS[k][0]}: no evidence in this case states {dl.KEYS[k][1]}, so the statement was not "
                  f"compared with evidence")
        elif k not in contradicted:
            ids = sorted({i for f in found if f.key == k for i in f.evidence_ids if i is not None})
            _note(f"{dl.KEYS[k][0]}: compared with evidence {', '.join(map(str, ids))}, which agrees with it")
    for c in conflicts:
        _warn(c.text())
    _print(_head_line(case))
    return EXIT_ATTENTION if conflicts else EXIT_OK


def cmd_m365_coverage(args) -> int:
    """The coverage cells of the case's incident window, the deadlines and what the evidence cannot show
    (valkyrie_ir.m365.coverage_output); writes analysis/valkyrie/results/coverage-<time>.json."""
    from valkyrie_ir import coverage, pseudonyms, store
    from valkyrie_ir.m365 import coverage_output as out, identity_gate

    case = _open_for_write(args.case_dir)
    with case_lock(case):
        con = store.connect(case, mode="query") if case.db_path.exists() else None
        try:
            now = datetime.now(timezone.utc)
            try:
                coverage.case_window(case.data)
            except coverage.WindowNotEvaluable as e:
                raise CaseError(f"{e}. Nothing was written.") from None
            key, created = pseudonyms.ensure(case)
            cov, facts = out.compute(case, con, now)
            gate = identity_gate.Gate(key, identity_gate.names(con))
        finally:
            if con is not None:
                con.close()
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        extra = out.document_extra(cov, facts)
        path = coverage.write_result(case, cov, stamp, extra, transform=lambda d: gate.mask(d, "the coverage result"))
        state = out.status(cov, facts)
        _audit(case, "m365 coverage", args._argv, outputs=_outputs(case, [path]),
               result={"status": state, "cells": len(cov.cells), "window": cov.window.as_dict(),
                       "computed_against_utc": coverage.iso(now),
                       "pseudonym_key": {"key_id": pseudonyms.key_id(key), "created": created},
                       "identity_gate": dict(sorted(gate.hits.items()))})
    if args.json:
        print(json.dumps(gate.mask(coverage.result_document(cov, stamp, extra), "the coverage output"), indent=2,
                         ensure_ascii=True))
    else:
        for line in out.lines(cov, facts, args.by, now):
            _print(gate.mask_text(line, "the coverage output"))
    tail = [f"Result: {case.rel(path)}", _head_line(case)]
    for line in tail:   # with --json, stdout holds the document only
        print(line, file=sys.stderr if args.json else sys.stdout, flush=True)
    return EXIT_OK if state == "covered" else EXIT_ATTENTION


def cmd_m365_report(args) -> int:
    """The coverage-centered report of the case's Microsoft 365 evidence with the P0 checklist
    (valkyrie_ir.m365.report); writes reports/m365-<time>.md and .json, and with --shareable the shareable files."""
    from valkyrie_ir import coverage, pseudonyms, store
    from valkyrie_ir.m365 import identity_gate, report

    case = _open_for_write(args.case_dir)
    with case_lock(case):
        con = store.connect(case, mode="query") if case.db_path.exists() else None
        try:
            now = datetime.now(timezone.utc)
            try:
                coverage.case_window(case.data)
            except coverage.WindowNotEvaluable as e:
                raise CaseError(f"{e}. Nothing was written.") from None
            key, created = pseudonyms.ensure(case)
            doc = report.build(case, con, now)
            tenants = {doc["case"]["tenant_id"]} | {t for e in case.evidence for t in (e.get("tenant_ids") or ())}
            gate = identity_gate.Gate(key, identity_gate.names(con), forbid=sorted(t for t in tenants if t))
        finally:
            if con is not None:
                con.close()
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        head = audit.head(case.audit_path)
        outs = report.write(case, doc, stamp, head, gate=gate, shareable_too=args.shareable)
        try:
            _audit(case, "m365 report", args._argv,
                   inputs=[{"path": e["path"], "sha256": e["sha256"]} for e in case.evidence if e.get("sha256")],
                   outputs=_outputs(case, outs),
                   result={"status": doc["coverage"]["status"], "cells": doc["coverage"]["cells"],
                           "p0": {s["id"]: s["state"] for s in doc["p0"]}, "window": doc["window"],
                           "shareable": bool(args.shareable),
                           "pseudonym_key": {"key_id": pseudonyms.key_id(key), "created": created},
                           "identity_gate": dict(sorted(gate.hits.items()))})
        except BaseException:   # nothing is kept unrecorded
            for p in outs:
                p.unlink(missing_ok=True)
            raise
    md = [o for o in outs if o.suffix == ".md"][0]
    _print(f"Report: {md}")
    _print(f"JSON:   {md.with_suffix('.json')}")
    for o in outs:
        if o.name.startswith(report.SHAREABLE_PREFIX + "-"):
            _print(f"Shareable: {o}")
    _print(f"Coverage: {doc['coverage']['status']} ({doc['coverage']['cells']:,} cells)")
    for s in doc["p0"]:
        line = f"{s['id']}: {report.STATE_TEXT[s['state']]}"
        if s["state"] in (report.LIMITS, report.OPEN):
            _warn(line)
        else:
            print(f"NOTE: {line}", file=sys.stderr, flush=True)
    for c in doc["case"]["conflicts"]:
        _warn(f"declaration conflict: {c['declaration']}")
    _print(_head_line(case))
    return EXIT_ATTENTION if report.attention(doc) else EXIT_OK


# The options of m365 timeline and m365 pivot whose value is an identity, an IP address, a device ID or a message ID:
# the audit log records the value as its pseudonym under the case's key (as given when it is one already), or as
# <masked> where no pseudonym class fits or the case has no key, never in clear (Q7).
SELECTOR_CLASS = {"--identity": "user", "--ip": "ip", "--device": "device", "--message-id": "msg"}


def _selector_argv(argv, key) -> list:
    from valkyrie_ir import pseudonyms

    def opt(word):
        hits = [o for o in SELECTOR_CLASS if len(word) > 2 and o.startswith(word)]
        return hits[0] if len(hits) == 1 else None

    def shown(o, value):
        if pseudonyms.TOKEN.fullmatch(value.strip()):
            return value.strip()
        cls = SELECTOR_CLASS[o]
        return pseudonyms.token(key, cls, value) if (cls and key is not None) else "<masked>"
    out, nxt = [], None
    for a in argv:
        if nxt is not None and isinstance(a, str):
            out.append(shown(nxt, a))
            nxt = None
            continue
        nxt = None
        if isinstance(a, str) and a.startswith("--") and "=" in a and opt(a.split("=", 1)[0]):
            name, _, value = a.partition("=")
            out.append(f"{name}={shown(opt(name), value)}")
        else:
            out.append(a)
            if isinstance(a, str) and a.startswith("--") and opt(a):
                nxt = opt(a)
    return out


def cmd_m365_timeline(args) -> int:
    """The case's Microsoft 365 records in time order with the coverage of each family over the span
    (valkyrie_ir.m365.timeline); with --format jsonl, writes the Timesketch export and its manifest."""
    from valkyrie_ir import coverage, pseudonyms, store
    from valkyrie_ir.m365 import identity_gate, timeline
    from valkyrie_ir.m365.pack import safe
    from valkyrie_ir.sendgrid.ingest import parse_utc

    if args.include_personal_data and args.format != "jsonl":
        print("error: m365 timeline: --include-personal-data writes the export in clear to the restricted folder: "
              "it needs --format jsonl. Nothing was written.", file=sys.stderr)
        return EXIT_USAGE
    try:
        start_arg = parse_utc(args.from_utc, "--from")
        end_arg = parse_utc(args.to_utc, "--to")
    except Exception as e:   # IntakeError: a usage error here
        print(f"error: m365 timeline: {e}. Nothing was written.", file=sys.stderr)
        return EXIT_USAGE
    families = tuple(dict.fromkeys(args.family or timeline.FAMILY_NAMES))
    case = _open_for_write(args.case_dir)
    with case_lock(case):
        con = store.connect(case, mode="query") if case.db_path.exists() else None
        try:
            now = datetime.now(timezone.utc)
            writes_pseudonyms = args.format == "jsonl" and not args.include_personal_data
            key, created = pseudonyms.ensure(case) if writes_pseudonyms else (pseudonyms.load(case), False)
            try:
                got = timeline.build(case, con, families=families, start_arg=start_arg, end_arg=end_arg,
                                     identity_value=args.identity, key=key, now=now)
            except timeline.TimelineError as e:
                raise CaseError(f"{e}. Nothing was written.") from None
            names = identity_gate.names(con) if writes_pseudonyms else {}
        finally:
            if con is not None:
                con.close()
        shown_rows = got["rows"][:args.limit] if args.limit is not None else got["rows"]
        outs, extra = [], {}
        if args.format == "jsonl":
            stamp = now.strftime("%Y%m%dT%H%M%SZ")
            if writes_pseudonyms:
                p = timeline.Pseudonymizer(key, got["nets"])
                gate = identity_gate.Gate(key, names)
                lines = [gate.mask(timeline.export_row(r, p, got["nets"]), "the timeline export", f"line {n}")
                         for n, r in enumerate(shown_rows, 1)]
                ident = None if args.identity is None else _selector_argv(["--identity", args.identity], key)[1]
            else:
                lines = [timeline.export_row(r, None, got["nets"]) for r in shown_rows]
                ident = args.identity
            body = "".join(json.dumps(x, ensure_ascii=True, sort_keys=True) + "\n" for x in lines)
            import hashlib
            cut = sum(1 for x in lines if x.get("cut_fields"))
            if writes_pseudonyms:
                folder = case.results_dir
                from valkyrie_ir.sendgrid.enrich import real_dir
                real_dir(case, folder)
                sfx = timeline.unique_suffix(folder, stamp, [("timeline-", ".jsonl"), ("timeline-", ".json")])
                jname, mname = f"timeline-{stamp}{sfx}.jsonl", f"timeline-{stamp}{sfx}.json"
            else:
                folder = timeline.restricted_folder(case, "timeline", stamp)
                jname, mname = "timeline.jsonl", "timeline.json"
            man = timeline.manifest(got, families=families, limit=args.limit, exported=len(lines), cut=cut,
                                    file_name=jname, sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
                                    identity_shown=ident, stamp=stamp, now=now,
                                    restricted=not writes_pseudonyms)
            if writes_pseudonyms:
                man = gate.mask(man, "the timeline manifest")
            files = [(jname, body), (mname, json.dumps(man, indent=2, ensure_ascii=True, sort_keys=True) + "\n")]
            if not writes_pseudonyms:
                files.append(("README.txt", timeline.RESTRICTED_README.format(
                    command="timeline", listing=f"{jname}: one JSON object per record (Timesketch fields message, "
                                                f"datetime, timestamp_desc), identities in clear\n{mname}: filters, "
                                                f"counts and coverage")))
            outs = timeline.write_files(case, folder, files)
            result = {"status": got["status"], "rows_in_span": len(got["rows"]), "exported": len(lines),
                      "families": list(families), "restricted": not writes_pseudonyms}
            if writes_pseudonyms:
                result["pseudonym_key"] = {"key_id": pseudonyms.key_id(key), "created": created}
                result["identity_gate"] = dict(sorted(gate.hits.items()))
            try:
                _audit(case, "m365 timeline", _selector_argv(args._argv, key), outputs=_outputs(case, outs),
                       result=result)
            except BaseException:
                for o in outs:
                    o.unlink(missing_ok=True)
                raise
    _print(coverage.NO_DETECTIONS)
    w = got["window"]
    _print(f"Incident window: {coverage.iso(w.start)} to {coverage.iso(w.end)}" if w else
           f"Incident window: none: {safe(got['window_reason'])}")
    s, e = got["start"], got["end"]
    _print(f"Span: {coverage.iso(s) if s else 'none'} ({got['span_basis']['from']}) to "
           f"{coverage.iso(e) if e else 'none'} ({got['span_basis']['to']}); families: {', '.join(families)}")
    if got["picked"] is not None:
        pk = got["picked"]
        _print(f"Identity: {len(pk['clusters'])} cluster(s) selected ({pk['given_as']}); "
               + (f"{len(pk['heuristic'])} heuristically linked cluster(s) not included: "
                  + ", ".join(pk["heuristic"]) if pk["heuristic"] else "no heuristic link"))
    if args.format == "text":
        _print("")
        for r in shown_rows:
            _print(timeline.row_line(r, got["nets"]))
    _print("")
    _print(f"Rows in the span: {len(got['rows']):,}" + (f" ({len(shown_rows):,} shown, --limit {args.limit})"
                                                        if args.limit is not None and args.limit < len(got['rows'])
                                                        else "") + "; " + (", ".join(
        f"{f} {got['counts'].get(f, 0):,}" for f in families)))
    for fam, n in sorted(got["without_time"].items()):
        _warn(f"{fam}: {n:,} record(s) without a time (ts_utc) are in no span and not shown")
    _print("IP intelligence: " + got["nets"].status)
    _print("Coverage of each family over the span (tenant cells):")
    for line in timeline.coverage_lines(got["coverage"]):
        _print(line)
    if outs:
        for o in outs:
            _print(f"{'Restricted' if args.include_personal_data else 'Result'}: {case.rel(o)}")
        if args.include_personal_data:
            _warn("the restricted folder holds identities, IP addresses and message IDs in clear; keep it inside the "
                  "case")
        _print(_head_line(case))
    return EXIT_OK if got["status"] == "covered" else EXIT_ATTENTION


def _m365_restricted_delete(case: Case, args) -> int:
    from valkyrie_ir.m365 import restricted

    deleted: list[dict] = []
    with case_lock(case):
        d, command = restricted.folder_of(case, args.delete)
        key = _key(case)
        recorded: dict[str, str] = {}
        for e in audit.entries(case.audit_path):
            if e.get("command") == command:
                for o in e.get("outputs", []):
                    recorded[key(o["path"])] = o["sha256"]
        try:
            restricted.retire(case, d, recorded, deleted)
        except BaseException as exc:
            if deleted:   # some files are gone: record which, so that verify stops expecting them
                _audit(case, M365_RESTRICTED_DELETE, args._argv,
                       result={"deleted": deleted, "failed": f"{type(exc).__name__}: {exc}"})
            raise
        _audit(case, M365_RESTRICTED_DELETE, args._argv, result={"directory": case.rel(d), "made_by": command,
                                                                 "deleted": deleted})
    changed = [x["path"] for x in deleted if x["sha256"] and x["sha256"] != x["recorded_sha256"]]
    missing = [x["path"] for x in deleted if x["sha256"] is None]
    _print(f"Deleted {sum(1 for x in deleted if x['sha256']):,} file(s) and the folder {d}. The audit log records "
           f"the deletion with each file's SHA-256; verify no longer expects these files.")
    if changed:
        _warn(f"changed since they were recorded (their current SHA-256 is in the audit log): {', '.join(changed)}")
    if missing:
        _note(f"already missing before this command: {', '.join(missing)}")
    _note("the data the folder held remains in the evidence, in the store (analysis/valkyrie/evidence.duckdb) and in "
          "any copy made of the folder.")
    _print(_head_line(case))
    return EXIT_ATTENTION if changed else EXIT_OK


def cmd_m365_restricted(args) -> int:
    """The pack's restricted folder (valkyrie_ir.m365.restricted): the pseudonym map, device IDs and names, user IP
    addresses and the snapshot objects in clear; or, with --delete, the removal of a restricted folder of the pack."""
    from valkyrie_ir import pseudonyms, store
    from valkyrie_ir.m365 import pack as m365_pack, restricted

    case = _open_for_write(args.case_dir)
    if args.delete:
        return _m365_restricted_delete(case, args)
    with case_lock(case):
        if not case.db_path.exists():
            raise CaseError("the case holds no store, so it has no Microsoft 365 records to write. Nothing was "
                            "written.")
        con = store.connect(case, mode="query")
        try:
            have = set(store.existing_tables(con))
            if not have & set(m365_pack.TABLES):
                raise CaseError("the case holds no Microsoft 365 records. Nothing was written.")
            key, created = pseudonyms.ensure(case)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            folder, paths, counts = restricted.write(case, con, key, stamp)
        finally:
            con.close()
        try:
            _audit(case, restricted.COMMAND, args._argv, inputs=_evidence_inputs(case), outputs=_outputs(case, paths),
                   result={"directory": case.rel(folder), "files": [p.name for p in paths], "counts": counts,
                           "pseudonym_key": {"key_id": pseudonyms.key_id(key), "created": created}})
        except BaseException:
            for p in paths:
                case.guard_output(p).unlink(missing_ok=True)
            os.rmdir(case.guard_output(folder))
            raise
    _warn("the restricted folder holds identities, device names, IP addresses and message IDs in clear, beside their "
          "pseudonyms; keep it inside the case and share it only with people who need it")
    _print(f"Restricted folder (owner-only): {case.rel(folder)}")
    for p in paths:
        _print(f"  {p.name}")
    _print(f"{counts['pseudonyms']:,} pseudonym(s), {counts['devices']:,} device value(s), "
           f"{counts['ip_addresses']:,} IP address row(s), {counts['snapshot_objects']:,} snapshot object(s)")
    _print(_head_line(case))
    return EXIT_OK


PIVOT_SELECTORS = ("identity", "session", "token", "ip", "app", "device", "message_id")


def cmd_m365_pivot(args) -> int:
    """Every record of the case's Microsoft 365 families that holds one value, with the link basis of each match and
    the coverage of each family over the span (valkyrie_ir.m365.pivot); with --json, writes
    analysis/valkyrie/results/pivot-<time>.json."""
    from valkyrie_ir import coverage, pseudonyms, store
    from valkyrie_ir.m365 import identity_gate, pivot, timeline
    from valkyrie_ir.m365.pack import safe
    from valkyrie_ir.sendgrid.ingest import parse_utc

    kind = next(k for k in PIVOT_SELECTORS if getattr(args, k) is not None)
    value = getattr(args, kind)
    try:
        start_arg = parse_utc(args.from_utc, "--from")
        end_arg = parse_utc(args.to_utc, "--to")
    except Exception as e:   # IntakeError: a usage error here
        print(f"error: m365 pivot: {e}. Nothing was written.", file=sys.stderr)
        return EXIT_USAGE
    case = _open_for_write(args.case_dir)
    with case_lock(case):
        con = store.connect(case, mode="query") if case.db_path.exists() else None
        try:
            now = datetime.now(timezone.utc)
            key, created = pseudonyms.ensure(case) if args.json else (pseudonyms.load(case), False)
            try:
                got = timeline.build(case, con, families=timeline.FAMILY_NAMES, start_arg=start_arg, end_arg=end_arg,
                                     identity_value=None, key=key, now=now)
                sel = pivot.select(got["rows"], got["clusters"], kind, value, key)
            except (timeline.TimelineError, pivot.PivotError) as e:
                raise CaseError(f"{e}. Nothing was written.") from None
            names = identity_gate.names(con) if args.json else {}
        finally:
            if con is not None:
                con.close()
        counts: dict = {}
        for r, _links in sel["matched"]:
            counts[r["family"]] = counts.get(r["family"], 0) + 1
        got["coverage"] = timeline.family_coverage(got["cov"], got["window_reason"], timeline.FAMILY_NAMES,
                                                   got["start"], got["end"], counts)
        got["status"] = timeline.status_of(got["coverage"])
        path = None
        if args.json:
            stamp = now.strftime("%Y%m%dT%H%M%SZ")
            p = timeline.Pseudonymizer(key, got["nets"])
            gate = identity_gate.Gate(key, names)
            if kind in pivot.TOKEN_CLASS:
                v = value.strip()
                shown = v if pseudonyms.TOKEN.fullmatch(v) else p.token(pivot.TOKEN_CLASS[kind], v)
            else:
                shown = value.strip()
            doc = gate.mask(pivot.document(got, sel, kind=kind, shown_value=shown, p=p, nets=got["nets"], stamp=stamp,
                                           now=now), "the pivot result")
            text = json.dumps(doc, indent=2, ensure_ascii=True, sort_keys=True) + "\n"
            from valkyrie_ir.sendgrid.enrich import real_dir
            real_dir(case, case.results_dir)
            sfx = timeline.unique_suffix(case.results_dir, stamp, [("pivot-", ".json")])
            (path,) = timeline.write_files(case, case.results_dir, [(f"pivot-{stamp}{sfx}.json", text)])
            try:
                _audit(case, "m365 pivot", _selector_argv(args._argv, key), outputs=_outputs(case, [path]),
                       result={"status": got["status"], "selector": kind, "records": len(sel["matched"]),
                               "heuristic": len(sel["heuristic"]),
                               "pseudonym_key": {"key_id": pseudonyms.key_id(key), "created": created},
                               "identity_gate": dict(sorted(gate.hits.items()))})
            except BaseException:
                path.unlink(missing_ok=True)
                raise
    _print(coverage.NO_DETECTIONS)
    w = got["window"]
    _print(f"Incident window: {coverage.iso(w.start)} to {coverage.iso(w.end)}" if w else
           f"Incident window: none: {safe(got['window_reason'])}")
    s, e = got["start"], got["end"]
    _print(f"Span: {coverage.iso(s) if s else 'none'} ({got['span_basis']['from']}) to "
           f"{coverage.iso(e) if e else 'none'} ({got['span_basis']['to']})")
    _print(f"Pivot on --{kind.replace('_', '-')}: {len(sel['matched']):,} record(s) in the span"
           + (f", {len(sel['heuristic']):,} more by a heuristic link (not merged)" if sel["heuristic"] else ""))
    for title, items in (("", sel["matched"]), ("heuristic, not merged: ", sel["heuristic"])):
        by: dict = {}
        for r, links in items:
            by.setdefault(r["family"], []).append((r, links))
        for fam in timeline.FAMILY_NAMES:
            if fam not in by:
                continue
            _print("")
            _print(f"{title}{fam} ({len(by[fam]):,}):")
            for r, links in by[fam]:
                _print("  " + timeline.row_line(r, got["nets"]))
                _print("    link: " + "; ".join(pivot.link_text(li) for li in links))
    for fam, n in sorted(got["without_time"].items()):
        _warn(f"{fam}: {n:,} record(s) of the case without a time (ts_utc) are in no span and not searched")
    _print("")
    _print("IP intelligence: " + got["nets"].status)
    _print("Coverage of each family over the span (tenant cells):")
    for line in timeline.coverage_lines(got["coverage"]):
        _print(line)
    if path is not None:
        _print(f"Result: {case.rel(path)}")
        _print(_head_line(case))
    return EXIT_OK if got["status"] == "covered" else EXIT_ATTENTION


def cmd_m365_inspect(args) -> int:
    """Show how intake would read a Microsoft 365 file (valkyrie_ir.m365.inspect); needs no case, writes nothing."""
    from valkyrie_ir.m365 import inspect as m365_inspect
    p = Path(args.file)
    if not p.is_file():
        raise CaseError(f"{p} is not a regular file")
    try:
        lines, warnings, code = m365_inspect.inspect(p, source=args.source, shape=args.shape, encoding=args.encoding,
                                                     prefer_header=args.prefer_header, request=args.request,
                                                     query_object=args.query_object, assume_tz=args.assume_tz,
                                                     command=args.command,
                                                     powershell_session=args.powershell_session)
    except m365_inspect.InspectError as e:
        raise CaseError(f"{p}: {e}") from None
    for line in lines:
        _print(line)
    for w in warnings:
        _warn(w)
    return code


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
# The intake options only the Microsoft 365 source types read (valkyrie_ir.m365.pack.OPTIONS); every other source type
# refuses them.
M365_INTAKE_OPTIONS = ("shape", "part_of", "high_completeness", "prefer_header", "allow_other_tenant", "query_object",
                       "command", "powershell_session", "filter_kind")
M365_FLAGS = {"filter_kind": "--user-filter"}   # an option whose flag is not its key with '-' for '_'


def build_parser() -> argparse.ArgumentParser:
    from valkyrie_ir import declarations, registry
    from valkyrie_ir.sendgrid import sources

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
    it.add_argument("files", nargs="+", help="evidence files of one source type: plain, .gz or, for the source "
                                             "types read from a zip, .zip")
    it.add_argument("--source", required=True, choices=list(registry.source_names()),
                    help="what the files are: " + "; ".join(
                        f"{t.name}: {t.help}" for t in map(registry.source_type, registry.source_names())))
    it.add_argument("--requested-start", help="start of the window the export was asked for (ISO 8601; UTC if no offset)")
    it.add_argument("--requested-end", help="end of the window the export was asked for (ISO 8601)")
    it.add_argument("--filter", help="the exact filter or query used to make the export (e.g. the API key filter)")
    it.add_argument("--received-from", help="who supplied the file (e.g. SendGrid support ticket 12345)")
    it.add_argument("--collected-utc", help="when the file was exported or pulled (ISO 8601)")
    it.add_argument("--note", help="free-text note stored with the evidence entry")
    it.add_argument("--assume-tz", help="time zone for timestamps without an offset (default UTC)")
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
    it.add_argument("--max-uncompressed-gb", type=_positive_gb, default=200.0,
                    help="largest total uncompressed size of a zip, and largest decompressed size of a .gz file or "
                         ".gz zip member, in GB (default 200)")
    it.add_argument("--accept-unaccounted-lines", action="store_true",
                    help="store what parses even when lines are not accounted for or look like swallowed records")
    it.add_argument("--aggregated-by", choices=["day", "week", "month"],
                    help="the Stats API aggregated_by used for a stats file (default: detected from the dates, "
                         "else day)")
    it.add_argument("--records-key", metavar="KEY",
                    help="for an export in JSON that holds its records in an object with other keys: the key of the "
                         "array of records")
    it.add_argument("--request", metavar="'METHOD URL'",
                    help="for an Email Logs or account configuration file that holds one response: its request "
                         "line, for example 'GET https://api.sendgrid.com/v3/logs/SG_MESSAGE_ID' or 'GET "
                         "https://api.sendgrid.com/v3/api_keys?limit=100' (default: the lines of NAME.request.txt "
                         "next to the file, one per response). A configuration file is read by the endpoint its "
                         "request line names. For --source entra-signins and entra-audit: the Graph request of a "
                         "file, for example 'GET https://graph.microsoft.com/beta/auditLogs/signIns?$filter=...', "
                         "which gives its API version, its filter and whether it asked for the first page; for "
                         "--source m365-ual, the request of a file of auditLogQuery records, 'GET "
                         "https://graph.microsoft.com/v1.0/security/auditLog/queries/ID/records'; for --source "
                         "m365-snapshot, the request of a saved Graph list, for example 'GET "
                         "https://graph.microsoft.com/v1.0/subscribedSkus'")
    it.add_argument("--request-body", metavar="FILE",
                    help="for an Email Logs file: the file of its search request bodies, one JSON body per response "
                         "(default: NAME.request.json next to the file)")
    it.add_argument("--headers", metavar="FILE",
                    help="for an Email Logs or account configuration file: the file of its response headers as "
                         "'curl -D' writes them, one block per response (default: NAME.headers.txt next to the "
                         "file). For an Event Webhook file of POST bodies: the file of their request headers, one "
                         "block of 'Name: value' lines (or one JSON object) per body, in the same order (default: "
                         "NAME.headers.txt next to the file)")
    it.add_argument("--snapshot", metavar="LABEL",
                    help="for account configuration files and Microsoft 365 snapshots (--source m365-snapshot): the "
                         "snapshot the file belongs to, the same for every file of one pull and different for each "
                         "later pull (default: the --collected-utc value). --collected-utc is required for these "
                         "files")
    it.add_argument("--on-behalf-of", metavar="SUBUSER",
                    help="for account configuration files: the subuser the requests were made for (the value of "
                         "their on-behalf-of header); its files form a view of their own (default: the parent "
                         "account)")
    it.add_argument("--webhook-id", metavar="ID",
                    help="for Event Webhook files: the id of the webhook that posted every batch of the file, as "
                         "the webhook settings show it (default: a logged POST's own webhook_id, else not "
                         "recorded)")
    it.add_argument("--public-key-file", metavar="FILE",
                    help="for Event Webhook files: a file that holds the webhook's verification key as the settings "
                         "give it (base64; white space and PEM armor are ignored), next to the batch file or in an "
                         "evidence folder of the case. Without it, the keys of the configuration snapshots in the "
                         "case are tried")
    it.add_argument("--shape", metavar="SHAPE",
                    help="for --source m365-ual: the export shape, where the file does not tell it "
                         "(ual.purview_csv, ual.sual_csv, ual.mgmt_api_json or ual.auditlogquery_json); a CSV with AuditData but without "
                         "ResultIndex and ResultCount is read only with it. For --source entra-signins (signin.graph_v1, "
                         "signin.graph_beta) and entra-audit (diraudit.graph_v1, diraudit.graph_beta): the API "
                         "version, where neither --request, @odata.context nor a beta-only property tells it")
    it.add_argument("--part-of", metavar="LABEL",
                    help="for the Microsoft 365 source types: the file is part of a larger export (the same LABEL for "
                         "every part), so the export's cap cannot be checked on the file alone")
    it.add_argument("--prefer-header", choices=["yes", "no", "unknown"],
                    help="for --source entra-signins and entra-audit: whether the Graph request carried 'Prefer: "
                         "include-unknown-enum-members' (default: not stated, recorded as unknown; without yes, the "
                         "evolvable enum fields get the field state enum_mask_possible)")
    it.add_argument("--allow-other-tenant", metavar="REASON",
                    help="for the Microsoft 365 source types: keep records that name a tenant other than the case's, "
                         "labeled cross-tenant, and record REASON (without it, intake refuses such a file and changes "
                         "nothing)")
    it.add_argument("--query-object", metavar="FILE",
                    help="for --source m365-ual and a file of Graph auditLogQuery records (ual.auditlogquery_json): "
                         "the saved auditLogQuery object of that query (the response of GET "
                         "/security/auditLog/queries/ID), next to the file or in an evidence folder of the case. Its "
                         "isRecordCountLimitExceeded decides the cap; without it the cap is not evaluable unless the "
                         "file shows one")
    it.add_argument("--command", metavar="CMDLINE",
                    help="for --source m365-snapshot and Exchange Online PowerShell output (Get-AdminAuditLogConfig, "
                         "Get-OrganizationConfig, Get-Mailbox) saved with ConvertTo-Json or Export-Csv: the command line that wrote the file. "
                         "Recorded with addresses masked; a cmdlet output is read only with it")
    it.add_argument("--powershell-session", choices=["exchange-online", "security-compliance"],
                    help="for --source m365-snapshot with --command: the PowerShell session the cmdlet ran in "
                         "(Exchange Online PowerShell or Security & Compliance PowerShell), recorded as stated by the "
                         "analyst. Get-AdminAuditLogConfig's UnifiedAuditLogIngestionEnabled False reads as auditing "
                         "off at collection only with exchange-online: in Security & Compliance PowerShell it is "
                         "always False")
    it.add_argument("--user-filter", action="store_true",
                    help="for --source m365-ual with a recorded filter (--filter, --query-object or a $filter in "
                         "--request): state that the filter selects users (the portal's Users, -UserIds). Recorded "
                         "as filter_kind user, stated by the analyst; m365 coverage then gives the file's principal "
                         "set a not_observable cell for shared-mailbox and delegate activity, which a user filter "
                         "does not return")
    it.add_argument("--high-completeness", choices=["yes", "no", "unknown"],
                    help="for Search-UnifiedAuditLog output (ual.sual_csv): whether the search ran with "
                         "-HighCompleteness (default: not stated, recorded as unknown)")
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
    ea.add_argument("--user-filter", action="store_true",
                    help="for parsed --source m365-ual evidence with a recorded filter (--filter, given now or at "
                         "intake, --query-object, or a $filter in --request): state that the filter selects users, as "
                         "intake --user-filter does; recorded as filter_kind user, stated by the analyst")
    ea.set_defaults(func=cmd_annotate)

    sh = sub.add_parser("show", help="print one record by record_id, as stored at intake (contains personal data)")
    sh.add_argument("case_dir")
    sh.add_argument("record_id", help="a record_id as shown in the report (at least 8 characters)")
    sh.set_defaults(func=cmd_show)

    sg = sub.add_parser("sendgrid", help="SendGrid analyses").add_subparsers(dest="sg_command", required=True)
    si = sg.add_parser("inspect", help="show how the columns of a CSV export or the keys of an export in JSON map, "
                                       "without showing any values")
    si.add_argument("file", help="a CSV or JSON export (plain or .gz)")
    si.add_argument("--map", action="append", metavar="COLUMN=FIELD", help="try a column mapping, as for intake")
    si.add_argument("--delimiter", default=",", help="field separator of a CSV export (default ,)")
    si.add_argument("--encoding", default="utf-8", choices=ENCODING_CHOICES, help="file encoding (default utf-8)")
    si.add_argument("--records-key", metavar="KEY",
                    help="the key of the array that holds the records, when a JSON export holds them in an object "
                         "with other keys, as for intake")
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
    rc = sg.add_parser("recipients", help="write the personal data and secrets that other outputs leave out "
                                          "(recipient addresses; the account's users, sender identities and secrets "
                                          "from configuration snapshots) to a restricted folder, or delete such a "
                                          "folder")
    rc.add_argument("case_dir")
    rcg = rc.add_mutually_exclusive_group(required=True)
    rcg.add_argument("--include-personal-data", action="store_true",
                     help="confirm that recipient addresses, other personal data and account secrets may be "
                          "written out")
    rcg.add_argument("--delete", metavar="DIR",
                     help="delete a restricted folder this command made (analysis/valkyrie/restricted/"
                          "recipients-<time>) and record the deletion in the audit log; verify then no longer "
                          "expects its files. The data stays in the evidence and the store")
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

    m3 = sub.add_parser("m365", help="Microsoft 365: statements, coverage and file inspection").add_subparsers(dest="m365_command", required=True)
    md = m3.add_parser("declare", help="record the analyst's statements about the tenant and the incident in the case "
                                       "(each labeled 'stated by analyst, not reproduced', with its time)",
                       epilog="exit codes: 0 recorded; 1 recorded, and evidence in the case contradicts a statement "
                              "(both are kept and shown); 2 usage error; 3 error, nothing changed")
    md.add_argument("case_dir")
    md.add_argument("--tenant-id", help="the tenant ID (a GUID)")
    md.add_argument("--cloud", choices=declarations.CLOUDS)
    md.add_argument("--entra-edition", choices=declarations.ENTRA_EDITIONS)
    md.add_argument("--audit", choices=declarations.AUDIT_PLANS, help="Audit (Standard) or (Premium)")
    md.add_argument("--auditing-on-since", metavar="ISO", help="when auditing was turned on (ISO 8601)")
    md.add_argument("--incident-start", metavar="ISO",
                    help="start of the incident window (ISO 8601); without it, the earliest requested start of the "
                         "case's Microsoft 365 evidence")
    md.add_argument("--remediated-utc", metavar="ISO",
                    help="when the incident was remediated (ISO 8601), the end of the incident window; without it, "
                         "the latest --collected-utc of the case's Microsoft 365 evidence")
    md.add_argument("--note", metavar="TEXT", help="free-text note stored with the statements")
    md.set_defaults(func=cmd_m365_declare, opens_store=False)
    mc = m3.add_parser("coverage", help="the coverage cells of the case's incident window (codes, causes, qualifiers "
                                        "and claim tags per source, path, record class, principal set and UTC day), "
                                        "the retention deadlines and what the evidence cannot show; writes "
                                        "analysis/valkyrie/results/coverage-<time>.json",
                       epilog="exit codes: 0 every cell of the incident window is covered without qualifiers; 1 "
                              "anything else (a cell not covered, a qualifier, a limit, a conflicting declaration); 2 "
                              "usage error; 3 error, nothing written (no incident window: declare one with 'm365 "
                              "declare' or intake Microsoft 365 evidence with --requested-start and --collected-utc)")
    mc.add_argument("case_dir")
    mc.add_argument("--json", action="store_true", help="print the result document as JSON instead of the text")
    mc.add_argument("--by", choices=["source", "user", "day"], default="source",
                    help="group the cells by source family (default), by principal set (the tenant, the filter of a "
                         "filtered file, or a user's owner set named by its pseudonym; no user name is shown), or by "
                         "UTC day")
    mc.set_defaults(func=cmd_m365_coverage)
    mr = m3.add_parser("report", help="write the coverage-centered report of the case's Microsoft 365 evidence: the "
                                      "case and tenant facts, evidence by shape and status, coverage, deadlines, field "
                                      "availability, caps, what the evidence cannot show, the P0 checklist with each "
                                      "step's state and the vendor documentation, as reports/m365-<time>.md and .json "
                                      "(no user principal name, address, display name or device name)",
                       epilog="exit codes: 0 every cell of the incident window is covered without qualifiers, every "
                              "declared P0 step is answered and no declaration conflicts with the evidence; 1 written, "
                              "and something needs the analyst's attention; 2 usage error; 3 error, nothing written "
                              "(no incident window, or the report would hold an address, or a shareable file would "
                              "hold an identity value, a pseudonym or the tenant ID)")
    mr.add_argument("case_dir")
    mr.add_argument("--shareable", action="store_true",
                    help="also write reports/m365-shareable-<time>.md and .json and the CSV tables -coverage.csv, "
                         "-p0.csv and -evidence.csv: no tenant ID, no pseudonym, per-user principal sets counted, "
                         "every file checked by the identity gate")
    mr.set_defaults(func=cmd_m365_report)
    mt = m3.add_parser("timeline", help="the case's Microsoft 365 records in time order, with their time-model fields, "
                                        "operation, roles and the join basis of each identity, and the coverage of "
                                        "each family over the span; --format jsonl writes a Timesketch export",
                       epilog="exit codes: 0 every family asked is covered without qualifiers on every day of the "
                              "span; 1 anything else (a family not covered, a day outside the incident window, no "
                              "incident window); 2 usage error; 3 error, nothing written")
    mt.add_argument("case_dir")
    mt.add_argument("--from", dest="from_utc", metavar="ISO", help="start of the span (default: the incident window's "
                                                                   "start, else the first record's time)")
    mt.add_argument("--to", dest="to_utc", metavar="ISO", help="end of the span, exclusive (default: the incident "
                                                               "window's end, else just after the last record)")
    mt.add_argument("--family", action="append", choices=["ual", "signin", "dir_audit", "trace"],
                    help="only this family (repeatable; default: all four)")
    mt.add_argument("--identity", metavar="X", help="only the records of the identity X (a user principal name, "
                                                    "address, display name, object ID or other key, in clear or as "
                                                    "its user- pseudonym); recorded in the audit log as its "
                                                    "pseudonym")
    mt.add_argument("--limit", type=_positive_int, help="show or export at most N rows (the total is printed)")
    mt.add_argument("--format", choices=["text", "jsonl"], default="text",
                    help="text (default; identities in clear, writes nothing) or jsonl (writes "
                         "analysis/valkyrie/results/timeline-<time>.jsonl and its manifest .json, pseudonymized)")
    mt.add_argument("--include-personal-data", action="store_true",
                    help="with --format jsonl: write the export with identities in clear to "
                         "analysis/valkyrie/restricted/timeline-<time>/ instead")
    mt.set_defaults(func=cmd_m365_timeline)
    mx = m3.add_parser("restricted", help="write the pack's restricted folder (the pseudonym map, device IDs and "
                                          "names, user IP addresses and the snapshot objects, in clear), or delete "
                                          "a restricted folder of the pack",
                       epilog="exit codes: 0 written or deleted; 1 deleted, but a file had changed since it was "
                              "recorded; 2 usage error; 3 error, nothing written or deleted")
    mx.add_argument("case_dir")
    mxg = mx.add_mutually_exclusive_group(required=True)
    mxg.add_argument("--include-personal-data", action="store_true",
                     help="confirm that identities, device names, IP addresses and message IDs may be written in "
                          "clear to analysis/valkyrie/restricted/m365-<time>/")
    mxg.add_argument("--delete", metavar="DIR",
                     help="delete a restricted folder of the pack (analysis/valkyrie/restricted/m365-<time> or "
                          "timeline-<time>) and record the deletion in the audit log; verify then no longer expects "
                          "its files. The data stays in the evidence and the store")
    mx.set_defaults(func=cmd_m365_restricted)
    mp = m3.add_parser("pivot", help="every Microsoft 365 record that holds one value, with the link basis of each "
                                     "match (same_value, same_record, documented_field, heuristic, never merged), by "
                                     "family, and the coverage of each family over the span",
                       epilog="exit codes: 0 every family is covered without qualifiers on every day of the span; 1 "
                              "anything else; 2 usage error; 3 error, nothing written")
    mp.add_argument("case_dir")
    sel = mp.add_mutually_exclusive_group(required=True)
    sel.add_argument("--identity", metavar="X", help="an identity, in clear or as its user- pseudonym")
    sel.add_argument("--session", metavar="ID", help="a session ID (UAL AADSessionId or DeviceProperties SessionId, "
                                                     "sign-in sessionId)")
    sel.add_argument("--token", metavar="ID", help="a token ID (UAL AppAccessContext.UniqueTokenId, sign-in "
                                                   "uniqueTokenIdentifier)")
    sel.add_argument("--ip", metavar="IP", help="an IP address, in clear or as its ip- pseudonym")
    sel.add_argument("--app", metavar="ID", help="an application ID")
    sel.add_argument("--device", metavar="ID", help="a device ID, in clear or as its device- pseudonym")
    sel.add_argument("--message-id", dest="message_id", metavar="ID", help="an Internet message ID as written (letter "
                                                                       "case and angle brackets included), or its "
                                                                       "msg- pseudonym")
    mp.add_argument("--from", dest="from_utc", metavar="ISO", help="start of the span (default: the incident window's "
                                                                   "start)")
    mp.add_argument("--to", dest="to_utc", metavar="ISO", help="end of the span, exclusive (default: the incident "
                                                               "window's end)")
    mp.add_argument("--json", action="store_true", help="also write analysis/valkyrie/results/pivot-<time>.json, "
                                                        "pseudonymized")
    mp.set_defaults(func=cmd_m365_pivot)
    mi = m3.add_parser("inspect", help="show how intake would read a Microsoft 365 file: family, shape, collector, the "
                                       "columns or keys mapped, field states, rows, span and the cap check, without "
                                       "showing a value of a record (for auditLogQuery records it shows the query id, "
                                       "status and recordCountLimit, escaped; needs no case, writes nothing)")
    mi.add_argument("file", help="a UAL CSV, a Management Activity API content blob, a file of Graph auditLogQuery "
                                 "records, a file of Graph sign-in or directory audit list responses, or an EAC "
                                 "message trace Enhanced summary report, or a coverage-input snapshot (plain or .gz)")
    mi.add_argument("--source", choices=["m365-ual", "entra-signins", "entra-audit", "exo-message-trace",
                                         "m365-snapshot"],
                    help="the family, where the file does not tell it")
    mi.add_argument("--shape", metavar="SHAPE", help="the shape, as for intake --shape")
    mi.add_argument("--encoding", choices=ENCODING_CHOICES,
                    help="file encoding (default: from a byte order mark, else UTF-8)")
    mi.add_argument("--prefer-header", choices=["yes", "no", "unknown"], help="as for intake")
    mi.add_argument("--request", metavar="'GET URL'", help="the Graph request line, as for intake")
    mi.add_argument("--query-object", metavar="FILE", help="the saved auditLogQuery object, as for intake")
    mi.add_argument("--command", metavar="CMDLINE", help="the command line of a saved cmdlet output, as for intake")
    mi.add_argument("--powershell-session", choices=["exchange-online", "security-compliance"],
                    help="the PowerShell session of a saved cmdlet output, as for intake")
    mi.add_argument("--assume-tz", metavar="ZONE", help="as for intake: the time zone of message trace times "
                                                         "without an offset (default UTC)")
    mi.set_defaults(func=cmd_m365_inspect, opens_store=False)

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
    rk.set_defaults(func=cmd_references_check, opens_store=False)
    rl = rf.add_parser("list", help="print every registered reference with its owner and the claim it supports")
    rl.set_defaults(func=cmd_references_list, opens_store=False)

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
    bad = [i for i, a in enumerate(argv, 1) if isinstance(a, str) and not _utf8(a)]
    if bad:   # before any command runs: such a value could be read but not recorded
        print(f"error: argument {bad[0]} is not valid UTF-8 (a file name with bytes that are not UTF-8, for example), "
              f"so it cannot be recorded in case.json or the audit log. Nothing was changed. Give a copy of the file "
              f"a name in UTF-8, keep the original and its hash, and intake the copy.", file=sys.stderr)
        return EXIT_ERROR
    from valkyrie_ir import store
    try:   # before any command runs: DuckDB 1.4.0 to 1.4.3 can write a wrong shareable table
        if getattr(args, "opens_store", True):   # 'references check' and 'references list' open no store
            store.check_duckdb()
    except CaseError as e:
        print(f"error: {e}. Nothing was changed.", file=sys.stderr)
        return EXIT_ERROR

    def interrupted(signum) -> int:
        sigint = getattr(signal, "SIGINT", 2)
        print("interrupted" + (f" by signal {signum}" if signum and signum != sigint else ""), file=sys.stderr)
        return 128 + signum if signum else EXIT_INTERRUPTED

    with _signal_handlers():
        try:
            return args.func(args)
        except KeyboardInterrupt as e:
            return interrupted(getattr(e, "signum", None) or _SIGNAL[0])
        except Exception as e:
            # A signal arrived while DuckDB was running: DuckDB reports it as its own error, which code on the way
            # up can have wrapped in an error about the file it was reading.
            if _SIGNAL[0] or _case.interrupt_error(e):
                return interrupted(_SIGNAL[0])
            if isinstance(e, (CaseError, FileNotFoundError, audit.AuditError)):
                print(f"error: {e}", file=sys.stderr)
                return EXIT_ERROR
            if isinstance(e, (OSError, EOFError, UnicodeError, ValueError)):
                print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
                return EXIT_ERROR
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
        finally:
            _release_all()


def _utf8(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


if __name__ == "__main__":
    sys.exit(main())
