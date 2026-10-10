"""
VALKYRIE MCP Server — Timeline Tools

Wraps timeline generation utilities:
- log2timeline.py + psort.py (Plaso): super timeline from disk images
- MFTECmd (fallback: analyzeMFT): MFT (Master File Table) parsing with MACB timestamps

All execution goes through safe_subprocess (shell=False, denylist check, SHA256 audit).
Both tools return rows read from a CSV file the tool wrote, not from its console
output, so that CSV is hashed while it is read and recorded in the case audit log
as its own entry; the response's execution_id/output_sha256 point at that entry.

MFTECmd is driven the way registry.py drives RECmd (both parse their command
line with System.CommandLine 2.0.7, MFTECmd/MFTECmd.csproj at EricZimmerman/
MFTECmd@6aadd87): every value is attached to its option (``-f=<$MFT>``,
``--csv=<dir>``, ``--csvf=<name>``), so no argument starts with '@' (a response
file of further arguments) or '-', and paths are made absolute. SIFT installs
/usr/local/bin/MFTECmd as ``dotnet /opt/zimmermantools/MFTECmd.dll ${*}``, whose
unquoted ``${*}`` splits arguments at whitespace again and expands glob
characters, so MFTECmd.dll is run with dotnet directly: from VALKYRIE_MFTECMD (an
MFTECmd executable or MFTECmd.dll), else SIFT's install location, else MFTECmd on
PATH, where a re-splitting wrapper gets no argument containing whitespace or a
glob character.
"""

import csv
import hashlib
import io
import json
import os
import re
import shutil
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any

import denylist
from parsers import common as _common
from parsers.common import (
    build_tool_response,
    resplitting_wrapper,
    safe_subprocess,
    ToolExecutionError,
    MAX_OUTPUT_ROWS,
    MAX_RAW_OUTPUT_BYTES,
)


# log2timeline on a full disk image routinely takes hours.
PLASO_TIMEOUT = int(os.environ.get("VALKYRIE_PLASO_TIMEOUT", str(6 * 3600)))
PSORT_TIMEOUT = int(os.environ.get("VALKYRIE_PSORT_TIMEOUT", str(2 * 3600)))
MFT_TIMEOUT = int(os.environ.get("VALKYRIE_MFT_TIMEOUT", "1800"))
VERSION_TIMEOUT = 300

PLASO_STORE_NAME = "timeline.plaso"
# Provenance record written next to the store: which source it was built from,
# by which log2timeline execution, and whether that run completed.
PLASO_META_SUFFIX = ".meta.json"
_PLASO_META_SCHEMA = 1
MFT_CSV_NAME = "mft_output.csv"
# Record 0 of a $MFT starts with this signature; MFTECmd's GetFileType()
# identifies a $MFT by it (mftSig 0x454C4946), and analyzeMFT 3.x only warns
# without it and parses any file into 'Invalid' records.
MFT_SIGNATURE = b"FILE"
# analyzeMFT 3.x catches its own read and write failures, reports them and still
# exits 0 with a partial CSV (3.0.x prints them to stdout, 3.1.x logs them to
# stderr). Per-record messages are not listed: only that record is skipped.
# 3.1.x logs a failed read() of the $MFT ('Error reading record', after which it
# stops reading) as a WARNING that it shows only with --verbose (see _analyzemft_args).
ANALYZEMFT_FAILURES = ("An unexpected error occurred", "Error reading MFT file",
                       "Error reading record", "Error in write_csv_block", "Error writing chunk")


class CSVFilterError(ValueError):
    """A requested filter cannot be applied to this CSV (as opposed to matching nothing)."""


def _plaso_binary(name: str) -> str:
    """GIFT .deb installs use the ``.py`` names; pip installs drop the suffix."""
    for candidate in (f"{name}.py", name):
        if shutil.which(candidate):
            return candidate
    return f"{name}.py"  # let safe_subprocess report it as not found


def _analyzemft_binary() -> str | None:
    """analyzeMFT 3.x (pip, and SIFT's salt state) installs only the ``analyzemft``
    console script; the legacy 2.x package installed ``analyzeMFT.py``."""
    for candidate in ("analyzemft", "analyzeMFT.py"):
        if shutil.which(candidate):
            return candidate
    return None


def _analyzemft_args(binary: str, mft_path: str, csv_path: str, case_dir: str | None) -> list[str]:
    """analyzeMFT's arguments: CSV is the default output format of 2.x and 3.x.

    --verbose is added unless ``--version`` reports a version before 3.1. 3.1.x
    needs it to show 'Error reading record' (see ANALYZEMFT_FAILURES); 3.0.x
    rejects it (it has only -v, which 3.1 made --version). An unknown version
    gets it too: a rejected option fails the run visibly, a hidden read error
    would not.
    """
    try:
        run = safe_subprocess(binary, ["--version"], timeout=VERSION_TIMEOUT,
                              tool_name="extract_mft:analyzeMFT-version", case_dir=case_dir)
        found = re.search(r"(\d+)\.(\d+)", run["stdout"] + run["stderr"]) if run["exit_code"] == 0 else None
    except ToolExecutionError:
        found = None
    verbose = found is None or (int(found[1]), int(found[2])) >= (3, 1)
    return ["-f", mft_path, "-o", csv_path] + (["--verbose"] if verbose else [])


def _argv_path(path: str) -> str:
    """``path`` made absolute, unnormalised, for a tool's argv. A relative path
    could start with '@', which MFTECmd's System.CommandLine expands as a response
    file (it reads more arguments from that file), or with '-', which these
    tools' option parsers take as an option."""
    return path if os.path.isabs(path) else os.path.join(os.getcwd(), path)


# Where SIFT's saltstack state (sift/scripts/zimmerman.sls) installs MFTECmd.
SIFT_MFTECMD_DLL = "/opt/zimmermantools/MFTECmd.dll"

# What a shell expands in an unquoted ${*}: whitespace splits a word, and these
# make it a glob pattern.
_GLOB_CHARS = frozenset("*?[")


def _mftecmd_invocation() -> tuple[str, list[str]]:
    """Return ``(binary, leading_args)`` for running MFTECmd.

    Order: ``VALKYRIE_MFTECMD`` (an MFTECmd executable, or an MFTECmd.dll run
    with ``dotnet``), then SIFT's MFTECmd.dll, then ``MFTECmd`` on PATH.
    """
    override = os.environ.get("VALKYRIE_MFTECMD", "").strip()
    if override:
        if override.lower().endswith(".dll"):
            if not os.path.isfile(override):
                raise ToolExecutionError(
                    "MFTECmd", f"VALKYRIE_MFTECMD points to '{override}', which does not exist")
            return "dotnet", [override]
        return override, []
    if os.path.isfile(SIFT_MFTECMD_DLL):
        return "dotnet", [SIFT_MFTECMD_DLL]
    return "MFTECmd", []


def _mftecmd_command(mft_path: str, output_dir: str) -> tuple[str, list[str]]:
    """``(binary, argv)`` for one MFTECmd run over absolute paths (see _argv_path).
    Each value is attached to its option, so none is read as a response file or
    an option. A wrapper script that re-splits its arguments would undo this, so
    a path containing whitespace or a glob character is refused with one."""
    binary, leading_args = _mftecmd_invocation()
    args = [f"-f={mft_path}", f"--csv={output_dir}", f"--csvf={MFT_CSV_NAME}"]
    wrapper = resplitting_wrapper(binary)
    if wrapper and any(ch.isspace() or ch in _GLOB_CHARS for arg in args for ch in arg):
        raise ToolExecutionError(
            "MFTECmd", f"{wrapper} is a wrapper script that splits its arguments at spaces again and "
                       "expands glob characters, so a path containing whitespace or *, ? or [ cannot be "
                       "passed through it safely (it could even add MFTECmd options). Set VALKYRIE_MFTECMD "
                       "to the MFTECmd.dll path, which is run with dotnet directly.")
    return binary, leading_args + args


def _valid_date(value: str | None) -> str | None:
    if value is None:
        return None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError(f"Date filters must be YYYY-MM-DD, got {value!r}")
    try:
        date.fromisoformat(value)
    except ValueError:
        raise ValueError(f"Not a valid calendar date: {value!r}") from None
    return value


def _valid_range(start: str | None, end: str | None) -> tuple[str | None, str | None]:
    start, end = _valid_date(start), _valid_date(end)
    if start and end and start > end:
        raise ValueError(f"start_date {start} is after end_date {end}")
    return start, end


def _psort_date_filter(start: str | None, end: str | None) -> str | None:
    """psort event filter for whole days [start 00:00:00, end + 1 day 00:00:00) UTC.

    Plaso compares ``date`` at microsecond precision, so an inclusive
    ``<= 'end 23:59:59'`` bound would drop events in the last second of the end
    day. DATETIME() is plaso's explicit value type, first released in plaso
    20210213 (older psort cannot compile the filter and exits with an error); a
    bare string still works but logs a deprecation warning.
    """
    clauses = []
    if start:
        clauses.append(f"date >= DATETIME('{start}T00:00:00')")
    if end and date.fromisoformat(end) < date.max:
        next_day = date.fromisoformat(end) + timedelta(days=1)
        clauses.append(f"date < DATETIME('{next_day.isoformat()}T00:00:00')")
    return " and ".join(clauses) or None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _remove_if_exists(path: str) -> bool:
    """Remove a file; a symlink is removed itself, never its target."""
    if os.path.lexists(path):
        os.remove(path)
        return True
    return False


def _create_new_file(path: str) -> int:
    """Open a new file for writing: refused inside an evidence directory, and
    never through a symlink or over an existing file (O_EXCL)."""
    block = denylist.check_write_path(path)
    if block:
        raise OSError(block)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666)


def _write_blocked(paths: list[str]) -> str | None:
    for path in paths:
        block = denylist.check_write_path(path)
        if block:
            return f"{block} (output path {path})"
    return None


# --- Output-file audit records ------------------------------------------------

def _record_output_file(
    path: str,
    sha256: str,
    size_bytes: int,
    *,
    case_dir: str | None,
    tool_name: str,
    provenance: list[str],
    retain: bool = True,
    duration_seconds: float = 0.0,
) -> dict[str, Any]:
    """Audit-log a file a tool wrote (its real output, not its console stdout) as
    its own tool-execution.jsonl entry and return a description for the response.

    parsers.common.record_in_process_execution hashes an in-memory string; these
    files can be gigabytes, so the caller streams the hash and this writes the
    entry through the same audit internals. When ``retain`` is set and the file
    fits under the raw-output cap, a copy is kept as logs/raw/<execution_id>.out,
    like every subprocess's stdout, so the hash can be re-checked after the file
    in output_dir is regenerated.
    """
    execution_id = _common._next_execution_id()
    record: dict[str, Any] = {
        "path": path,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "execution_id": execution_id,
        "retained_copy": None,
    }
    if not case_dir:
        record["note"] = "No case directory set: the hash was not written to an audit log."
        return record

    _common._write_audit_entry(
        case_dir=case_dir,
        execution_id=execution_id,
        tool_name=tool_name,
        command=["record_output_file", os.path.realpath(path), *provenance],
        exit_code=0,
        output_sha256=sha256,
        output_length=size_bytes,
        duration_seconds=round(duration_seconds, 3),
        truncated=False,
    )
    if not retain:
        return record
    if size_bytes > MAX_RAW_OUTPUT_BYTES:
        record["note"] = (f"Larger than the {MAX_RAW_OUTPUT_BYTES // (1024 * 1024)} MB raw-output cap: "
                          "hash recorded, no copy kept under logs/raw.")
        return record
    raw_path = os.path.join(case_dir, "logs", "raw", f"{execution_id}.out")
    try:
        with open(path, "rb") as src, open(_create_new_file(raw_path), "wb") as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
        if _sha256_file(raw_path) == sha256:
            record["retained_copy"] = raw_path
        else:
            os.remove(raw_path)
            record["note"] = "File changed while it was being recorded: no copy kept under logs/raw."
    except OSError as e:
        record["note"] = f"Hash recorded, but no copy kept under logs/raw: {e}"
    return record


# --- Plaso storage provenance -----------------------------------------------

def _source_fingerprint(path: str) -> dict[str, Any]:
    """Identify the log2timeline source cheaply enough to check on every call.

    Files: realpath, size and mtime (hashing a multi-hundred-GB image per query
    is not practical). Directories: a digest over every file's relative path,
    size and mtime, so a file changed inside the tree is noticed.
    """
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        st = os.stat(real)
        return {"realpath": real, "type": "file", "size": st.st_size, "mtime_ns": st.st_mtime_ns}
    digest = hashlib.sha256()
    files = total = 0
    for root, dirs, names in os.walk(real):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(root, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue  # vanished while walking
            rel = os.path.relpath(full, real)
            digest.update(f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\n".encode("utf-8", "surrogateescape"))
            files += 1
            total += st.st_size
    return {"realpath": real, "type": "directory", "files": files, "size": total,
            "tree_sha256": digest.hexdigest()}


def _read_store_meta(meta_path: str) -> tuple[dict[str, Any] | None, str | None]:
    if not os.path.exists(meta_path):
        return None, f"no provenance record ({os.path.basename(meta_path)})"
    try:
        with open(meta_path, encoding="utf-8") as f:
            meta = json.load(f)
    except (OSError, ValueError) as e:
        return None, f"unreadable provenance record {meta_path}: {e}"
    if not isinstance(meta, dict) or meta.get("schema") != _PLASO_META_SCHEMA:
        return None, f"unrecognised provenance record {meta_path}"
    if meta.get("completed") and not (
        isinstance(meta.get("source"), dict)
        and isinstance(meta.get("log2timeline"), dict) and meta["log2timeline"].get("execution_id")
        and isinstance(meta.get("storage"), dict)
        and all(k in meta["storage"] for k in ("size", "mtime_ns", "sha256"))
    ):
        return None, f"incomplete provenance record {meta_path}"
    return meta, None


def _write_store_meta(meta_path: str, meta: dict[str, Any]) -> None:
    tmp = meta_path + ".tmp"
    _remove_if_exists(tmp)  # an interrupted write's leftover (or a planted symlink)
    with open(_create_new_file(tmp), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, meta_path)


def _discard_store(plaso_file: str, meta_path: str) -> bool:
    """Remove an incomplete store. The in-progress record is removed only after
    the store, so a store that could not be deleted stays marked as partial."""
    removed = _remove_if_exists(plaso_file)
    _remove_if_exists(meta_path)
    return removed


def _store_disposition(
    plaso_file: str, meta_path: str, image_path: str, fingerprint: dict[str, Any],
) -> tuple[str, dict[str, Any] | None, str | None]:
    """Decide what to do with output_dir's plaso store.

    Returns (action, meta, reason) with action one of:
      "extract"  no store: run log2timeline;
      "discard"  the store's own record says its log2timeline run never
                 completed (failure, timeout or a killed server): delete, re-run;
      "reuse"    a completed run over this same, unchanged source, and the store
                 is unchanged since;
      "refuse"   anything else (another source, unknown provenance, source or
                 store changed): the caller must choose, so nothing is deleted.
    """
    meta, meta_problem = _read_store_meta(meta_path)
    if not os.path.exists(plaso_file):
        return "extract", None, None
    if meta is None:
        return "refuse", None, (
            f"{plaso_file} already exists with {meta_problem}, so it may be partial or built "
            f"from another source. It was not reused or modified. Use a separate output_dir, "
            f"or move the store away to rebuild it from {image_path}.")
    if not meta.get("completed"):
        return "discard", meta, None

    recorded = meta.get("source") or {}
    l2t_id = (meta.get("log2timeline") or {}).get("execution_id")
    if recorded.get("realpath") != fingerprint["realpath"]:
        return "refuse", meta, (
            f"{plaso_file} holds the plaso store built from {recorded.get('realpath')!r} "
            f"(log2timeline {l2t_id}), not {fingerprint['realpath']!r}. It was not reused or "
            f"modified. Use a separate output_dir per source.")
    if recorded != fingerprint:
        return "refuse", meta, (
            f"The source changed since {plaso_file} was built by log2timeline {l2t_id}: "
            f"recorded {recorded}, now {fingerprint}. Evidence should not change; verify it "
            f"against its acquisition hash before rebuilding in a new output_dir.")
    st = os.stat(plaso_file)
    storage = meta.get("storage") or {}
    if (storage.get("size"), storage.get("mtime_ns")) != (st.st_size, st.st_mtime_ns):
        return "refuse", meta, (
            f"{plaso_file} was modified after log2timeline {l2t_id} completed (size/mtime differ "
            f"from its provenance record). It was not reused. Rebuild it in a new output_dir.")
    return "reuse", meta, None


def _plaso_version(binary: str, case_dir: str | None) -> str | None:
    result = safe_subprocess(binary, ["--version"], timeout=VERSION_TIMEOUT,
                             tool_name="generate_timeline:log2timeline-version", case_dir=case_dir)
    match = re.search(r"version\s+(\S+)", result["stdout"] + "\n" + result["stderr"])
    return match.group(1) if result["exit_code"] == 0 and match else None


def _build_store(
    image_path: str, plaso_file: str, meta_path: str, fingerprint: dict[str, Any],
    case_dir: str | None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, float]:
    """Run log2timeline into a fresh store. Returns (meta, error_response, duration).

    An in-progress record is written before log2timeline starts, and the store
    is deleted unless the run exits 0, so neither a failed run nor a timeout can
    leave a partial store that a later call would reuse.
    """
    binary = _plaso_binary("log2timeline")
    try:
        version = _plaso_version(binary, case_dir)
    except ToolExecutionError as e:
        return None, build_tool_response(tool_name="generate_timeline", data=None,
                                         evidence_file=image_path, error=f"log2timeline unavailable: {e}"), 0.0

    meta: dict[str, Any] = {
        "schema": _PLASO_META_SCHEMA,
        "completed": False,
        "source": fingerprint,
        "source_path": image_path,
        "storage_path": plaso_file,
        "plaso": {"binary": binary, "binary_path": shutil.which(binary), "version": version},
        "started_at": _now(),
    }
    _write_store_meta(meta_path, meta)

    completed = False
    duration = 0.0
    try:
        try:
            result = safe_subprocess(
                binary,
                ["--unattended", "--status_view", "none", "--partitions", "all",
                 "--volumes", "all", "--storage-file", plaso_file, image_path],
                timeout=PLASO_TIMEOUT,
                tool_name="generate_timeline:log2timeline",
                case_dir=case_dir,
            )
        except ToolExecutionError as e:
            removed = _discard_store(plaso_file, meta_path)
            note = " The partial storage file was removed." if removed else ""
            return None, build_tool_response(tool_name="generate_timeline", data=None,
                                             evidence_file=image_path,
                                             error=f"log2timeline did not complete: {e}.{note}"), duration
        duration = result["duration_seconds"]
        problem = None
        if result["exit_code"] != 0:
            problem = f"log2timeline failed (exit {result['exit_code']}): {result['stderr'][-1000:]}"
        elif not os.path.isfile(plaso_file) or os.path.getsize(plaso_file) == 0:
            problem = (f"log2timeline exited 0 but wrote no storage file at {plaso_file}: "
                       f"{(result['stdout'] + result['stderr'])[-1000:]}")
        if problem:
            removed = _discard_store(plaso_file, meta_path)
            if removed:
                problem += " The partial storage file was removed."
            return None, build_tool_response(
                tool_name="generate_timeline", data=None, evidence_file=image_path,
                output_sha256=result["sha256"], execution_id=result["execution_id"],
                duration_seconds=duration, error=problem), duration

        st = os.stat(plaso_file)
        store_sha = _sha256_file(plaso_file)
        store_record = _record_output_file(
            plaso_file, store_sha, st.st_size, case_dir=case_dir,
            tool_name="generate_timeline:storage",
            provenance=[f"produced_by={result['execution_id']}", f"source={fingerprint['realpath']}"],
            retain=False)
        meta.update({
            "completed": True,
            "completed_at": _now(),
            "log2timeline": {
                "execution_id": result["execution_id"],
                "exit_code": result["exit_code"],
                "stdout_sha256": result["sha256"],
                "duration_seconds": duration,
            },
            "storage": {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": store_sha,
                        "record_execution_id": store_record["execution_id"]},
        })
        _write_store_meta(meta_path, meta)
        completed = True
        return meta, None, duration
    finally:
        if not completed:
            _discard_store(plaso_file, meta_path)


def generate_timeline(
    image_path: str,
    output_dir: str,
    start_date: str | None = None,
    end_date: str | None = None,
    filter_path: str | None = None,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Generate a super timeline using log2timeline/plaso.

    Two-step process:
    1. log2timeline: parse the source (disk image, directory or single file such
       as an .evtx) into a plaso storage file, unattended, all partitions/volumes.
       An existing store in output_dir is reused only when its provenance record
       (timeline.plaso.meta.json) shows a completed run over the same, unchanged
       source; a store left by an interrupted run is rebuilt, and any other store
       is refused rather than deleted.
    2. psort: export to CSV, with the date range applied as a psort event filter
       (whole days, end date inclusive). The path filter is applied while
       streaming the CSV, before truncation.
    """
    if not os.path.exists(image_path):
        return build_tool_response(
            tool_name="generate_timeline",
            data=None,
            evidence_file=image_path,
            error=f"Source not found: {image_path}",
        )
    image_path, output_dir = _argv_path(image_path), _argv_path(output_dir)
    try:
        start_date, end_date = _valid_range(start_date, end_date)
    except ValueError as e:
        return build_tool_response(tool_name="generate_timeline", data=None,
                                   evidence_file=image_path, error=str(e))

    plaso_file = os.path.join(output_dir, PLASO_STORE_NAME)
    meta_path = plaso_file + PLASO_META_SUFFIX
    csv_file = os.path.join(output_dir, "timeline.csv")
    # Each file is checked too: a symlink in output_dir could point into evidence.
    block = _write_blocked([output_dir, plaso_file, meta_path, meta_path + ".tmp", csv_file])
    if block:
        return build_tool_response(tool_name="generate_timeline", data=None,
                                   evidence_file=image_path, error=block)

    os.makedirs(output_dir, exist_ok=True)

    # Step 1: a plaso store built from exactly this source
    fingerprint = _source_fingerprint(image_path)
    action, meta, reason = _store_disposition(plaso_file, meta_path, image_path, fingerprint)
    if action == "refuse":
        return build_tool_response(tool_name="generate_timeline", data=None,
                                   evidence_file=image_path, error=reason)
    discarded_partial = None
    if action == "discard":
        discarded_partial = {"started_at": meta.get("started_at"),
                             "source": (meta.get("source") or {}).get("realpath")}
        _discard_store(plaso_file, meta_path)

    total_duration = 0.0
    reused = action == "reuse"
    if not reused:
        meta, error_response, total_duration = _build_store(
            image_path, plaso_file, meta_path, fingerprint, case_dir)
        if error_response:
            return error_response
    l2t_id = meta["log2timeline"]["execution_id"]

    # Step 2: Sort and export with psort, filtering by date inside plaso
    psort_args = ["--status_view", "none", "-o", "l2tcsv", "-w", csv_file, plaso_file]
    event_filter = _psort_date_filter(start_date, end_date)
    if event_filter:
        psort_args.append(event_filter)
    _remove_if_exists(csv_file)  # psort refuses to overwrite; the CSV is derived output of this tool

    try:
        result_psort = safe_subprocess(
            _plaso_binary("psort"),
            psort_args,
            timeout=PSORT_TIMEOUT,
            tool_name="generate_timeline:psort",
            case_dir=case_dir,
        )
    except ToolExecutionError:
        _remove_if_exists(csv_file)  # never leave a partial export behind
        raise
    total_duration += result_psort["duration_seconds"]

    if result_psort["exit_code"] != 0:
        _remove_if_exists(csv_file)
        return build_tool_response(
            tool_name="generate_timeline",
            data=None,
            evidence_file=image_path,
            output_sha256=result_psort["sha256"],
            execution_id=result_psort["execution_id"],
            duration_seconds=total_duration,
            error=f"psort failed (exit {result_psort['exit_code']}): {result_psort['stderr'][-1000:]}",
        )

    started = time.monotonic()
    try:
        streamed = _stream_csv(csv_file, path_filter=filter_path)
    except OSError as e:
        return build_tool_response(
            tool_name="generate_timeline",
            data=None,
            evidence_file=image_path,
            execution_id=result_psort["execution_id"],
            error=f"Failed to read timeline CSV: {e}",
        )
    csv_record = _record_output_file(
        csv_file, streamed["sha256"], streamed["size_bytes"], case_dir=case_dir,
        tool_name="generate_timeline:csv",
        provenance=[f"produced_by={result_psort['execution_id']}", f"storage_built_by={l2t_id}",
                    f"storage_sha256={meta['storage']['sha256']}"],
        duration_seconds=time.monotonic() - started)

    return build_tool_response(
        tool_name="generate_timeline",
        data={
            "entries": streamed["rows"],
            "total_entries": streamed["total_rows"],
            "matching_entries": streamed["matching_rows"],
            "truncated": streamed["truncated"],
            "columns": streamed["columns"],
            "csv_file": csv_file,
            "csv_sha256": streamed["sha256"],
            "output_files": [csv_record],
            "plaso_file": plaso_file,
            "reused_storage": reused,
            "log2timeline_execution_id": l2t_id,
            "psort_execution_id": result_psort["execution_id"],
            "storage": {
                "path": plaso_file,
                "sha256": meta["storage"]["sha256"],
                "size_bytes": meta["storage"]["size"],
                "built_at": meta.get("completed_at"),
                "plaso_version": (meta.get("plaso") or {}).get("version"),
                "source": meta["source"],
                "provenance_record": meta_path,
            },
            "discarded_partial_storage": discarded_partial,
            "date_filter": {"start": start_date, "end": end_date, "psort_filter": event_filter},
            "path_filter": filter_path,
        },
        evidence_file=image_path,
        output_sha256=csv_record["sha256"],
        execution_id=csv_record["execution_id"],
        duration_seconds=total_duration,
    )


# --- CSV streaming -----------------------------------------------------------

class _HashingReader(io.RawIOBase):
    """Raw reader that hashes every byte it hands out, so the rows parsed from a
    file and the SHA-256 recorded for it come from the same single read."""

    def __init__(self, raw):
        self._raw = raw
        self.digest = hashlib.sha256()
        self.size = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        n = self._raw.readinto(buffer)
        if n:
            self.digest.update(memoryview(buffer)[:n])
            self.size += n
        return n


def _unique_columns(header: list[str]) -> list[str]:
    """Strip names and suffix repeats (analyzeMFT 2.x repeats 'FN Info Creation
    date' for each filename attribute; a dict would keep only the last one)."""
    seen: dict[str, int] = {}
    out = []
    for name in header:
        name = name.strip()
        seen[name] = seen.get(name, 0) + 1
        out.append(name if seen[name] == 1 else f"{name} ({seen[name]})")
    return out


def _stream_csv(
    csv_path: str,
    *,
    path_filter: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    max_rows: int = MAX_OUTPUT_ROWS,
) -> dict[str, Any]:
    """Stream a CSV, applying filters to EVERY row and keeping the first matches.

    Returns rows (<= max_rows), total_rows (all rows read), matching_rows (rows
    passing all filters), truncated (matching_rows > len(rows)), columns,
    date_columns, and sha256/size_bytes of the exact bytes the rows came from.

    Raises CSVFilterError if a date filter is requested but no column is a known
    timestamp column (that would otherwise return zero rows as if none matched).
    """
    needle = path_filter.lower() if path_filter else None
    rows: list[dict[str, Any]] = []
    total = matching = 0
    with open(csv_path, "rb") as raw:
        hashing = _HashingReader(raw)
        text = io.TextIOWrapper(io.BufferedReader(hashing), encoding="utf-8-sig",
                                errors="replace", newline="")
        header = next(csv.reader(text), None) or []
        columns = _unique_columns(header)
        date_columns = [col for col, name in zip(columns, header) if name.strip() in DATE_COLUMNS]
        if (start_date or end_date) and not date_columns:
            raise CSVFilterError(
                "A date filter was requested, but none of this CSV's columns is a known "
                f"timestamp column (columns: {', '.join(columns[:40]) or 'none'}). Refusing to "
                "report zero matches for a filter that cannot be evaluated.")
        reader = csv.DictReader(text, fieldnames=columns)
        for row in reader:
            total += 1
            if needle and not any(needle in str(v).lower() for v in row.values()):
                continue
            if (start_date or end_date) and not _row_in_date_range(row, start_date, end_date,
                                                                    columns=date_columns):
                continue
            matching += 1
            if len(rows) < max_rows:
                rows.append(row)
        text.read()  # drain so the hash covers the whole file
    return {"rows": rows, "total_rows": total, "matching_rows": matching,
            "truncated": matching > len(rows), "columns": columns,
            "date_columns": date_columns,
            "sha256": hashing.digest.hexdigest(), "size_bytes": hashing.size}


# --- MFT parsing -------------------------------------------------------------

def _csv_has_header(path: str) -> bool:
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
        header = next(csv.reader(f), None)
    return bool(header) and any(field.strip() for field in header)


def _csv_problem(result: dict[str, Any], csv_path: str, *,
                 failure_messages: tuple[str, ...] = ()) -> str | None:
    """Why a parser run did not produce a usable CSV, or None if it did.

    MFTECmd's Main is ``async Task`` and discards InvokeAsync's result, so it
    exits 0 after "Unknown file type!" or "There was an error loading the file!"
    without writing a CSV: the CSV, not the exit code, is the success signal.
    MFTECmd logs those errors to stdout, so stdout goes into the reason.
    Any of ``failure_messages`` in the output is a failure too (see
    ANALYZEMFT_FAILURES).
    """
    output = f"{result.get('stdout') or ''}\n{result.get('stderr') or ''}"
    reported = next((m for m in failure_messages if m in output), None)
    if result["exit_code"] != 0:
        problem = f"exit {result['exit_code']}"
    elif reported:
        problem = f"exited 0 but reported {reported!r}, so its CSV may be partial"
    elif not os.path.isfile(csv_path):
        problem = "exited 0 but wrote no CSV"
    elif not _csv_has_header(csv_path):
        problem = "exited 0 but wrote an empty CSV (no header row)"
    else:
        return None
    stdout = (result.get("stdout") or "").strip()
    stderr = (result.get("stderr") or "").strip()
    details = [f"stdout: {stdout[-800:]}" if stdout else "", f"stderr: {stderr[-800:]}" if stderr else ""]
    details = [d for d in details if d]
    return problem + (f" ({'; '.join(details)})" if details else "")


def extract_mft(
    image_path: str,
    output_dir: str,
    start_date: str | None = None,
    end_date: str | None = None,
    filter_path: str | None = None,
    *,
    case_dir: str | None = None,
) -> dict[str, Any]:
    """Parse an extracted $MFT file using MFTECmd (fallback: analyzeMFT).

    The input must be an extracted $MFT, not a disk image: extract it first with
    extract_file (inode 0 on NTFS). A file that does not start with the 'FILE'
    signature is refused before either parser runs. analyzeMFT runs when MFTECmd
    is missing or produces no CSV, except after MFTECmd rejected the file type.
    Filters are applied to every row before truncation.
    """
    if not os.path.isfile(image_path):
        return build_tool_response(
            tool_name="extract_mft",
            data=None,
            evidence_file=image_path,
            error=f"$MFT file not found: {image_path}",
        )
    image_path, output_dir = _argv_path(image_path), _argv_path(output_dir)
    try:
        with open(image_path, "rb") as f:
            signature = f.read(len(MFT_SIGNATURE))
    except OSError as e:
        return build_tool_response(tool_name="extract_mft", data=None, evidence_file=image_path,
                                   error=f"Cannot read {image_path}: {e}")
    if signature != MFT_SIGNATURE:
        return build_tool_response(
            tool_name="extract_mft", data=None, evidence_file=image_path,
            error=(f"Not an extracted $MFT: {image_path} starts with "
                   f"{'0x' + signature.hex() if signature else 'nothing (empty file)'}, not the "
                   f"'FILE' signature of MFT record 0. extract_mft does not parse disk images; "
                   f"extract $MFT first with extract_file (inode 0 on NTFS)."))
    try:
        start_date, end_date = _valid_range(start_date, end_date)
    except ValueError as e:
        return build_tool_response(tool_name="extract_mft", data=None,
                                   evidence_file=image_path, error=str(e))

    csv_output = os.path.join(output_dir, MFT_CSV_NAME)
    block = _write_blocked([output_dir, csv_output])
    if block:
        return build_tool_response(tool_name="extract_mft", data=None,
                                   evidence_file=image_path, error=block)

    os.makedirs(output_dir, exist_ok=True)
    # A parser that fails leaves this path untouched, so a previous run's CSV
    # would be read as this run's output.
    _remove_if_exists(csv_output)

    failures: list[str] = []
    result: dict[str, Any] | None = None
    parser = None
    last_run: dict[str, Any] | None = None
    rejected = False

    try:
        mftecmd, mftecmd_args = _mftecmd_command(image_path, output_dir)
        run = safe_subprocess(
            mftecmd,
            mftecmd_args,
            timeout=MFT_TIMEOUT,
            tool_name="extract_mft",
            case_dir=case_dir,
        )
    except ToolExecutionError as e:
        failures.append(f"MFTECmd: {e.reason}")
    else:
        last_run = run
        problem = _csv_problem(run, csv_output)
        if problem is None:
            result, parser = run, "MFTECmd"
        else:
            failures.append(f"MFTECmd [{run['execution_id']}] {problem}")
            # Not an $MFT to MFTECmd: analyzeMFT would turn it into garbage records.
            rejected = "Unknown file type!" in run["stdout"] + run["stderr"]
            if rejected:
                failures.append("analyzeMFT fallback skipped: MFTECmd did not recognise the file as an $MFT")

    if result is None and not rejected:
        _remove_if_exists(csv_output)  # partial output of the failed run
        amft = _analyzemft_binary()
        if amft is None:
            failures.append("analyzeMFT fallback: neither 'analyzemft' nor 'analyzeMFT.py' is on PATH")
        else:
            try:
                run = safe_subprocess(
                    amft,
                    _analyzemft_args(amft, image_path, csv_output, case_dir),
                    timeout=MFT_TIMEOUT,
                    tool_name="extract_mft:analyzeMFT",
                    case_dir=case_dir,
                )
            except ToolExecutionError as e:
                failures.append(f"{amft}: {e.reason}")
            else:
                last_run = run
                problem = _csv_problem(run, csv_output, failure_messages=ANALYZEMFT_FAILURES)
                if problem is None:
                    result, parser = run, amft
                else:
                    failures.append(f"{amft} [{run['execution_id']}] {problem}")

    if result is None:
        _remove_if_exists(csv_output)
        return build_tool_response(
            tool_name="extract_mft",
            data=None,
            evidence_file=image_path,
            output_sha256=last_run["sha256"] if last_run else "",
            execution_id=last_run["execution_id"] if last_run else "",
            duration_seconds=last_run["duration_seconds"] if last_run else 0.0,
            error="MFT parsing failed: " + " | ".join(failures),
        )

    started = time.monotonic()
    try:
        streamed = _stream_csv(csv_output, path_filter=filter_path,
                               start_date=start_date, end_date=end_date)
    except (OSError, CSVFilterError) as e:
        return build_tool_response(
            tool_name="extract_mft",
            data=None,
            evidence_file=image_path,
            output_sha256=result["sha256"],
            execution_id=result["execution_id"],
            duration_seconds=result["duration_seconds"],
            error=f"Failed to read MFT CSV ({parser}): {e}",
        )
    csv_record = _record_output_file(
        csv_output, streamed["sha256"], streamed["size_bytes"], case_dir=case_dir,
        tool_name="extract_mft:csv",
        provenance=[f"produced_by={result['execution_id']}", f"parser={parser}"],
        duration_seconds=time.monotonic() - started)

    return build_tool_response(
        tool_name="extract_mft",
        data={
            "entries": streamed["rows"],
            "total_entries": streamed["total_rows"],
            "matching_entries": streamed["matching_rows"],
            "displayed_entries": len(streamed["rows"]),
            "truncated": streamed["truncated"],
            "columns": streamed["columns"],
            "date_columns": streamed["date_columns"],
            "csv_file": csv_output,
            "csv_sha256": streamed["sha256"],
            "output_files": [csv_record],
            "parser": parser,
            "parser_execution_id": result["execution_id"],
            "fallback_reason": " | ".join(failures) or None,
            "filters": {
                "start_date": start_date,
                "end_date": end_date,
                "path": filter_path,
            },
        },
        evidence_file=image_path,
        output_sha256=csv_record["sha256"],
        execution_id=csv_record["execution_id"],
        duration_seconds=result["duration_seconds"],
    )


DATE_COLUMNS = (
    # MFTECmd ($SI = 0x10, $FN = 0x30)
    "Created0x10", "LastModified0x10", "LastRecordChange0x10", "LastAccess0x10",
    "Created0x30", "LastModified0x30", "LastRecordChange0x30", "LastAccess0x30",
    # analyzeMFT 3.x (src/analyzeMFT/constants.py CSV_HEADER)
    "SI Creation Time", "SI Modification Time", "SI Access Time", "SI Entry Time",
    "FN Creation Time", "FN Modification Time", "FN Access Time", "FN Entry Time",
    # analyzeMFT 2.x (analyzemft/mft.py header; FN columns repeat per filename)
    "Std Info Creation date", "Std Info Modification date", "Std Info Access date",
    "Std Info Entry date", "FN Info Creation date", "FN Info Modification date",
    "FN Info Modify date", "FN Info Access date", "FN Info Entry date",
    # generic
    "created", "modified", "accessed", "changed",
    "Date", "date", "Timestamp", "timestamp",
)


def _row_in_date_range(
    row: dict[str, Any],
    start: str | None,
    end: str | None,
    *,
    columns: list[str] | tuple[str, ...] = DATE_COLUMNS,
) -> bool:
    """True if ANY timestamp column falls within [start, end] (inclusive days)."""
    for col in columns:
        val = str(row.get(col) or "")[:10]
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", val):
            continue
        if (start is None or val >= start) and (end is None or val <= end):
            return True
    return False


def _filter_by_date(
    rows: list[dict[str, Any]],
    date_str: str,
    after: bool = True,
) -> list[dict[str, Any]]:
    """Filter rows by date on any known timestamp column.

    A filter that matches nothing returns an empty list (never the unfiltered
    input), and rows without a parseable timestamp are excluded.
    """
    start, end = (date_str, None) if after else (None, date_str)
    return [row for row in rows if _row_in_date_range(row, start, end)]
